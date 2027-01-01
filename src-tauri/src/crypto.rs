use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

pub const SALT_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 12;
pub const PBKDF2_ITERS: u32 = 310_000;

/// Vault formats: "NCKV" magic + version + KDF id + params + salt, followed by
/// the AES-256-GCM blob (nonce || ciphertext || tag). Format v3 (current) has
/// the same header layout as v2 but authenticates the header as AES-GCM AAD,
/// so a tampered header (e.g. weakened Argon2id parameters) fails decryption
/// instead of being silently accepted. Legacy vaults have no header (32-byte
/// salt || blob), always use PBKDF2-HMAC-SHA256 and are never written any more.
pub const VAULT_MAGIC: &[u8; 4] = b"NCKV";
pub const VAULT_FORMAT_V2: u8 = 2;
pub const VAULT_FORMAT_V3: u8 = 3;
pub const VAULT_FORMAT_LATEST: u8 = VAULT_FORMAT_V3;
pub const KDF_ARGON2ID: u8 = 1;
/// Header length of the versioned formats (v2 and v3).
pub const V2_HEADER_LEN: usize = 52;
pub const ARGON2_M_COST: u32 = 19_456; // KiB (19 MiB, OWASP minimum recommendation)
pub const ARGON2_T_COST: u32 = 2;
pub const ARGON2_P_COST: u32 = 1;
/// Upper bounds protect against crafted/corrupted headers that would otherwise
/// request gigabytes of memory or minutes of CPU before authentication.
pub const ARGON2_M_MIN: u32 = 8 * 1024;
pub const ARGON2_M_MAX: u32 = 256 * 1024; // 256 MiB
pub const ARGON2_T_MIN: u32 = 1;
pub const ARGON2_T_MAX: u32 = 10;
pub const ARGON2_P_MIN: u32 = 1;
pub const ARGON2_P_MAX: u32 = 4;
/// Cap on `m_cost * t_cost` (KiB passes; default = 38,912).
pub const ARGON2_MAX_WORK: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    AuthFailed(String),
    VaultCorrupted(String),
    VaultNotFound(String),
    AlreadyExists(String),
    InvalidArgument(String),
    Internal(String),
}

impl VaultError {
    pub fn auth_failed(msg: impl Into<String>) -> Self {
        VaultError::AuthFailed(msg.into())
    }
    pub fn corrupted(msg: impl Into<String>) -> Self {
        VaultError::VaultCorrupted(msg.into())
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        VaultError::VaultNotFound(msg.into())
    }
    pub fn already_exists(msg: impl Into<String>) -> Self {
        VaultError::AlreadyExists(msg.into())
    }
    pub fn invalid_argument(msg: impl Into<String>) -> Self {
        VaultError::InvalidArgument(msg.into())
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        VaultError::Internal(msg.into())
    }

    pub fn code(&self) -> &'static str {
        match self {
            VaultError::AuthFailed(_) => "AUTH_FAILED",
            VaultError::VaultCorrupted(_) => "VAULT_CORRUPTED",
            VaultError::VaultNotFound(_) => "VAULT_NOT_FOUND",
            VaultError::AlreadyExists(_) => "ALREADY_EXISTS",
            VaultError::InvalidArgument(_) => "INVALID_ARGUMENT",
            VaultError::Internal(_) => "INTERNAL_ERROR",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            VaultError::AuthFailed(m)
            | VaultError::VaultCorrupted(m)
            | VaultError::VaultNotFound(m)
            | VaultError::AlreadyExists(m)
            | VaultError::InvalidArgument(m)
            | VaultError::Internal(m) => m.as_str(),
        }
    }
}

impl std::ops::Deref for VaultError {
    type Target = str;
    fn deref(&self) -> &str {
        self.message()
    }
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message())
    }
}

impl std::error::Error for VaultError {}

impl serde::Serialize for VaultError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("VaultError", 3)?;
        state.serialize_field("ok", &false)?;
        state.serialize_field("code", self.code())?;
        state.serialize_field("error", self.message())?;
        state.end()
    }
}

/// Derive a 256-bit symmetric key using PBKDF2-HMAC-SHA256.
/// Wrapped in `Zeroizing` so the derived key material is wiped on drop.
pub fn derive_key(password: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), salt, PBKDF2_ITERS, key.as_mut());
    key
}

/// Derive a 256-bit key with Argon2id (v1.3). Mirrors `derive_key_argon2` in
/// src/server.py; identical password/salt/params produce identical keys.
pub fn derive_key_argon2(
    password: &str,
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| VaultError::internal(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|e| VaultError::internal(e.to_string()))?;
    Ok(key)
}

#[derive(Debug, Clone, Copy)]
pub struct ParsedVault<'a> {
    pub version: u8,
    pub kdf: &'static str,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: &'a [u8],
    pub blob: &'a [u8],
    /// Authenticated as AES-GCM AAD in format v3; empty for older formats.
    pub aad: &'a [u8],
}

/// Detect the vault format from its bytes without deriving a key.
pub fn parse_vault(raw: &[u8]) -> Result<ParsedVault<'_>, VaultError> {
    if raw.len() >= 4 && &raw[..4] == VAULT_MAGIC {
        if raw.len() < V2_HEADER_LEN + NONCE_BYTES + 16 {
            return Err(VaultError::corrupted("Corrupted vault file (too short)."));
        }
        let version = raw[4];
        let kdf_id = raw[5];
        if !(version == VAULT_FORMAT_V2 || version == VAULT_FORMAT_V3) || kdf_id != KDF_ARGON2ID {
            return Err(VaultError::corrupted("Unsupported vault format or KDF."));
        }
        let m_cost = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let t_cost = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let p_cost = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]);
        if !(ARGON2_M_MIN..=ARGON2_M_MAX).contains(&m_cost)
            || !(ARGON2_T_MIN..=ARGON2_T_MAX).contains(&t_cost)
            || !(ARGON2_P_MIN..=ARGON2_P_MAX).contains(&p_cost)
            || u64::from(m_cost) * u64::from(t_cost) > ARGON2_MAX_WORK
        {
            return Err(VaultError::corrupted("Unsupported Argon2id parameters."));
        }
        Ok(ParsedVault {
            version,
            kdf: "argon2id",
            m_cost,
            t_cost,
            p_cost,
            salt: &raw[20..V2_HEADER_LEN],
            blob: &raw[V2_HEADER_LEN..],
            aad: if version == VAULT_FORMAT_V3 {
                &raw[..V2_HEADER_LEN]
            } else {
                &[]
            },
        })
    } else {
        if raw.len() < SALT_BYTES + NONCE_BYTES + 16 {
            return Err(VaultError::corrupted("Corrupted vault file (too short)."));
        }
        Ok(ParsedVault {
            version: 1,
            kdf: "pbkdf2-sha256",
            m_cost: 0,
            t_cost: 0,
            p_cost: 0,
            salt: &raw[..SALT_BYTES],
            blob: &raw[SALT_BYTES..],
            aad: &[],
        })
    }
}

pub fn derive_vault_key(
    password: &str,
    parsed: &ParsedVault<'_>,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    // Only legacy (format v1) vaults use PBKDF2; every versioned format is Argon2id.
    if parsed.version == 1 {
        Ok(derive_key(password, parsed.salt))
    } else {
        derive_key_argon2(
            password,
            parsed.salt,
            parsed.m_cost,
            parsed.t_cost,
            parsed.p_cost,
        )
    }
}

/// Serialize a versioned vault header (format v2 or v3 layout).
pub fn vault_header(version: u8, m_cost: u32, t_cost: u32, p_cost: u32, salt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(V2_HEADER_LEN);
    out.extend_from_slice(VAULT_MAGIC);
    out.push(version);
    out.push(KDF_ARGON2ID);
    out.push(0);
    out.push(0);
    out.extend_from_slice(&m_cost.to_be_bytes());
    out.extend_from_slice(&t_cost.to_be_bytes());
    out.extend_from_slice(&p_cost.to_be_bytes());
    out.extend_from_slice(salt);
    out
}

/// Rebuild the full vault file bytes from a parsed vault and a blob that was
/// encrypted for that same vault, preserving its format (v3, v2 or legacy).
pub fn reencode_vault(parsed: &ParsedVault<'_>, blob: &[u8]) -> Vec<u8> {
    if parsed.version == 1 {
        let mut out = Vec::with_capacity(parsed.salt.len() + blob.len());
        out.extend_from_slice(parsed.salt);
        out.extend_from_slice(blob);
        out
    } else {
        let mut out = vault_header(
            parsed.version,
            parsed.m_cost,
            parsed.t_cost,
            parsed.p_cost,
            parsed.salt,
        );
        out.extend_from_slice(blob);
        out
    }
}

/// Decrypt the blob of a parsed vault with the AAD its format calls for.
pub fn decrypt_vault_blob(parsed: &ParsedVault<'_>, key: &[u8; 32]) -> Result<String, VaultError> {
    decrypt_with_aad(parsed.blob, key, parsed.aad)
}

/// Encrypt `plaintext` and return the complete vault file bytes for `parsed`.
/// Argon2id vaults are always written in the latest format, whose header is
/// authenticated as AES-GCM AAD: a v2 file is upgraded here the first time it
/// is saved. Legacy PBKDF2 vaults keep their headerless format until an
/// explicit KDF upgrade or password change, both of which write v3.
pub fn encrypt_vault_file(
    parsed: &ParsedVault<'_>,
    key: &[u8; 32],
    plaintext: &str,
) -> Result<Vec<u8>, VaultError> {
    if parsed.version == 1 {
        return Ok(reencode_vault(parsed, &encrypt(plaintext, key)?));
    }
    let header = vault_header(
        VAULT_FORMAT_LATEST,
        parsed.m_cost,
        parsed.t_cost,
        parsed.p_cost,
        parsed.salt,
    );
    let blob = encrypt_with_aad(plaintext, key, &header)?;
    let mut out = header;
    out.extend_from_slice(&blob);
    Ok(out)
}

/// Encrypt a payload into a fresh Argon2id vault file (new salt, default
/// params, latest format).
pub fn new_argon2_vault_blob(password: &str, plaintext: &str) -> Result<Vec<u8>, VaultError> {
    let mut salt = [0u8; SALT_BYTES];
    rand::thread_rng().fill_bytes(&mut salt);
    let key = derive_key_argon2(password, &salt, ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST)?;
    let header = vault_header(
        VAULT_FORMAT_LATEST,
        ARGON2_M_COST,
        ARGON2_T_COST,
        ARGON2_P_COST,
        &salt,
    );
    let blob = encrypt_with_aad(plaintext, &key, &header)?;
    let mut out = header;
    out.extend_from_slice(&blob);
    Ok(out)
}

pub fn encrypt(plaintext: &str, key: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
    encrypt_with_aad(plaintext, key, &[])
}

/// AES-256-GCM with a random 96-bit nonce; `aad` is authenticated but not
/// encrypted. Returns nonce || ciphertext || tag.
pub fn encrypt_with_aad(
    plaintext: &str,
    key: &[u8; 32],
    aad: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| VaultError::internal(e.to_string()))?;
    let mut nonce_bytes = [0u8; NONCE_BYTES];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad,
            },
        )
        .map_err(|e| VaultError::internal(e.to_string()))?;

    let mut blob = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

pub fn decrypt(blob: &[u8], key: &[u8; 32]) -> Result<String, VaultError> {
    decrypt_with_aad(blob, key, &[])
}

pub fn decrypt_with_aad(blob: &[u8], key: &[u8; 32], aad: &[u8]) -> Result<String, VaultError> {
    if blob.len() < NONCE_BYTES + 16 {
        return Err(VaultError::corrupted("Corrupted vault blob (too short)"));
    }
    let (nonce_bytes, ciphertext) = blob.split_at(NONCE_BYTES);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| VaultError::internal(e.to_string()))?;
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::auth_failed("Wrong master password or corrupted vault."))?;

    String::from_utf8(plaintext).map_err(|e| {
        let msg = format!("Invalid UTF-8: {}", e.utf8_error());
        let mut bytes = e.into_bytes();
        bytes.zeroize();
        VaultError::corrupted(msg)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_key_consistency() {
        let salt = [42u8; SALT_BYTES];
        let key1 = derive_key("test_master_pass_123", &salt);
        let key2 = derive_key("test_master_pass_123", &salt);
        assert_eq!(key1, key2);
        assert_eq!(key1.len(), 32);

        let salt_diff = [99u8; SALT_BYTES];
        let key_diff = derive_key("test_master_pass_123", &salt_diff);
        assert_ne!(key1, key_diff);
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let salt = [7u8; SALT_BYTES];
        let key = derive_key("secure_password_abc", &salt);
        let sample_payload = r#"{"entries":[{"id":"1","title":"OpenAI Key","key":"sk-proj-12345","category":"OpenAI"}]}"#;

        let encrypted = encrypt(sample_payload, &key).expect("Encryption failed");
        assert!(encrypted.len() > NONCE_BYTES + 16);

        let decrypted = decrypt(&encrypted, &key).expect("Decryption failed");
        assert_eq!(decrypted, sample_payload);
    }

    #[test]
    fn test_decrypt_wrong_password_fails() {
        let salt = [7u8; SALT_BYTES];
        let correct_key = derive_key("correct_password", &salt);
        let wrong_key = derive_key("wrong_password", &salt);

        let encrypted = encrypt("secret data", &correct_key).unwrap();
        let result = decrypt(&encrypted, &wrong_key);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Wrong master password"));
    }

    #[test]
    fn test_decrypt_tampered_ciphertext_fails() {
        let salt = [7u8; SALT_BYTES];
        let key = derive_key("password", &salt);
        let mut encrypted = encrypt("authenticated payload", &key).unwrap();

        let last_idx = encrypted.len() - 1;
        encrypted[last_idx] ^= 0xFF;

        let result = decrypt(&encrypted, &key);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_short_blob() {
        let key = [0u8; 32];
        let too_short = vec![0u8; 10];
        let result = decrypt(&too_short, &key);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Corrupted vault blob"));
    }

    #[test]
    fn test_unicode_and_emojis() {
        let salt = [1u8; SALT_BYTES];
        let key = derive_key("密码_🔑_test", &salt);
        let utf8_text = "密钥名称: 生产环境 Anthropic 密钥 🚀 | 状态: 正常";

        let encrypted = encrypt(utf8_text, &key).unwrap();
        let decrypted = decrypt(&encrypted, &key).unwrap();
        assert_eq!(decrypted, utf8_text);
    }

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0, "hex string must have even length");
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("invalid hex digit"))
            .collect()
    }

    #[test]
    fn test_fixed_vector_cross_compat() {
        // Deterministic vector shared with tests/test_cross_compatibility.py:
        // password + salt -> PBKDF2-HMAC-SHA256 key, then AES-256-GCM with a fixed nonce.
        let salt = [0x55u8; SALT_BYTES];
        let password = "CrossPlatformPassword2026!";
        let key = derive_key(password, &salt);
        let expected_key: [u8; 32] = [
            0xe2, 0x5f, 0x23, 0xe2, 0xd1, 0xcc, 0x82, 0x0e, 0xdb, 0x33, 0x76, 0x59, 0x13, 0x15,
            0x33, 0x20, 0x17, 0x1e, 0xe0, 0x49, 0xbc, 0x00, 0xb8, 0x02, 0x6f, 0x37, 0x83, 0x59,
            0x11, 0xb2, 0xc2, 0xf5,
        ];
        assert_eq!(&*key, &expected_key, "derived key must match fixed vector");

        let plaintext = r#"{"test":"cross_platform_ok"}"#;
        let blob = hex_to_bytes(
            "aaaaaaaaaaaaaaaaaaaaaaaa45a4c5441bc0d66ba4429edd66ed3c71523ce3c09d28a96a7816ddb049af8aa68e123c323002a89a177a3a00",
        );
        let decrypted = decrypt(&blob, &key).expect("Fixed vector decryption failed");
        assert_eq!(decrypted, plaintext);

        // Round-trip with fresh random nonce still works
        let fresh = encrypt(plaintext, &key).expect("Encryption failed");
        assert_eq!(decrypt(&fresh, &key).expect("Decryption failed"), plaintext);
    }

    #[test]
    fn test_vault_error_standardized_contract() {
        let auth_err = VaultError::auth_failed("Wrong master password or corrupted vault.");
        assert_eq!(auth_err.code(), "AUTH_FAILED");
        assert_eq!(
            auth_err.message(),
            "Wrong master password or corrupted vault."
        );
        assert!(auth_err.contains("Wrong master password"));

        let corrupted_err = VaultError::corrupted("Corrupted vault blob (too short)");
        assert_eq!(corrupted_err.code(), "VAULT_CORRUPTED");
        assert_eq!(corrupted_err.message(), "Corrupted vault blob (too short)");

        let not_found_err = VaultError::not_found("Vault file not found.");
        assert_eq!(not_found_err.code(), "VAULT_NOT_FOUND");

        let exists_err = VaultError::already_exists("Vault already exists.");
        assert_eq!(exists_err.code(), "ALREADY_EXISTS");

        let arg_err = VaultError::invalid_argument("Password required");
        assert_eq!(arg_err.code(), "INVALID_ARGUMENT");

        let internal_err = VaultError::internal("Disk I/O error");
        assert_eq!(internal_err.code(), "INTERNAL_ERROR");

        let json_val = serde_json::to_value(&auth_err).expect("Serialization failed");
        assert_eq!(json_val["ok"], false);
        assert_eq!(json_val["code"], "AUTH_FAILED");
        assert_eq!(
            json_val["error"],
            "Wrong master password or corrupted vault."
        );

        let json_arg = serde_json::to_value(&arg_err).expect("Serialization failed");
        assert_eq!(json_arg["ok"], false);
        assert_eq!(json_arg["code"], "INVALID_ARGUMENT");
        assert_eq!(json_arg["error"], "Password required");
    }

    #[test]
    fn test_sensitive_memory_zeroization() {
        let salt = [0x33u8; SALT_BYTES];
        let mut derived = derive_key("TestZeroizeMasterPassword!2026", &salt);
        assert!(derived.iter().any(|&b| b != 0));
        derived.zeroize();
        assert_eq!(&*derived, &[0u8; 32]);

        let mut password = Zeroizing::new(String::from("SensitivePassword_999"));
        assert!(!password.is_empty());
        password.zeroize();
        assert!(password.is_empty());
        assert_eq!(password.len(), 0);
    }

    #[test]
    fn test_argon2id_fixed_vector() {
        let salt = [0x55u8; SALT_BYTES];
        let key = derive_key_argon2(
            "CrossPlatformPassword2026!",
            &salt,
            ARGON2_M_COST,
            ARGON2_T_COST,
            ARGON2_P_COST,
        )
        .unwrap();
        // Shared with test_argon2id_fixed_vector in tests/test_crypto.py
        let expected: [u8; 32] = [
            0x28, 0x44, 0x29, 0xcc, 0xb6, 0xfa, 0xfc, 0xce, 0xf2, 0xb6, 0xd4, 0x22, 0x27, 0xdd,
            0x3b, 0xfe, 0x67, 0x80, 0x4f, 0xf9, 0x15, 0x5d, 0x17, 0x00, 0x5d, 0x3e, 0x34, 0x99,
            0xd0, 0x8e, 0x01, 0x31,
        ];
        assert_eq!(
            &*key, &expected,
            "argon2id key must match the Python fixed vector"
        );

        let other = derive_key_argon2(
            "another-password",
            &salt,
            ARGON2_M_COST,
            ARGON2_T_COST,
            ARGON2_P_COST,
        )
        .unwrap();
        assert_ne!(&*key, &*other);
    }

    #[test]
    fn test_vault_format_v2_and_legacy_parsing() {
        let blob = new_argon2_vault_blob("VaultFormatPass123!", r#"{"entries":[]}"#).unwrap();
        assert_eq!(&blob[..4], VAULT_MAGIC);
        let parsed = parse_vault(&blob).unwrap();
        assert_eq!(parsed.version, VAULT_FORMAT_LATEST);
        assert_eq!(parsed.kdf, "argon2id");
        assert_eq!(parsed.m_cost, ARGON2_M_COST);
        assert_eq!(parsed.t_cost, ARGON2_T_COST);
        assert_eq!(parsed.p_cost, ARGON2_P_COST);
        assert_eq!(parsed.aad.len(), V2_HEADER_LEN);
        assert_eq!(reencode_vault(&parsed, parsed.blob), blob);
        let key = derive_vault_key("VaultFormatPass123!", &parsed).unwrap();
        assert_eq!(
            decrypt_vault_blob(&parsed, &key).unwrap(),
            r#"{"entries":[]}"#
        );
        let wrong_key = derive_vault_key("WrongPass123!", &parsed).unwrap();
        assert!(decrypt_vault_blob(&parsed, &wrong_key).is_err());

        // v3 authenticates its header: weakening the Argon2id parameters, the
        // downgrade a v2 file silently accepted, now fails decryption.
        let mut downgraded = blob.clone();
        downgraded[8..12].copy_from_slice(&ARGON2_M_MIN.to_be_bytes());
        downgraded[12..16].copy_from_slice(&1u32.to_be_bytes());
        let downgraded_parsed = parse_vault(&downgraded).unwrap();
        let downgraded_key = derive_vault_key("VaultFormatPass123!", &downgraded_parsed).unwrap();
        assert!(decrypt_vault_blob(&downgraded_parsed, &downgraded_key).is_err());
        // Relabelling the header as v2 to drop the AAD is rejected as well.
        let mut relabelled = blob.clone();
        relabelled[4] = VAULT_FORMAT_V2;
        let relabelled_parsed = parse_vault(&relabelled).unwrap();
        assert!(decrypt_vault_blob(&relabelled_parsed, &key).is_err());

        // A genuine v2 file (unauthenticated header) still unlocks and is
        // upgraded to v3 by the next write, under the same key.
        let v2_salt = [0x21u8; SALT_BYTES];
        let v2_key = derive_key_argon2(
            "VaultFormatPass123!",
            &v2_salt,
            ARGON2_M_COST,
            ARGON2_T_COST,
            ARGON2_P_COST,
        )
        .unwrap();
        let mut v2 = vault_header(
            VAULT_FORMAT_V2,
            ARGON2_M_COST,
            ARGON2_T_COST,
            ARGON2_P_COST,
            &v2_salt,
        );
        v2.extend(encrypt(r#"{"entries":[]}"#, &v2_key).unwrap());
        let v2_parsed = parse_vault(&v2).unwrap();
        assert_eq!(v2_parsed.version, 2);
        assert!(v2_parsed.aad.is_empty());
        assert_eq!(
            decrypt_vault_blob(&v2_parsed, &v2_key).unwrap(),
            r#"{"entries":[]}"#
        );
        assert_eq!(reencode_vault(&v2_parsed, v2_parsed.blob), v2);
        let upgraded = encrypt_vault_file(&v2_parsed, &v2_key, r#"{"entries":[]}"#).unwrap();
        assert_eq!(upgraded[4], VAULT_FORMAT_LATEST);
        assert_eq!(&upgraded[20..52], &v2_salt[..]);
        let upgraded_parsed = parse_vault(&upgraded).unwrap();
        assert_eq!(
            decrypt_vault_blob(&upgraded_parsed, &v2_key).unwrap(),
            r#"{"entries":[]}"#
        );

        // Legacy PBKDF2 vault: 32-byte salt + blob
        let salt = [0x77u8; SALT_BYTES];
        let legacy_key = derive_key("LegacyPass123!", &salt);
        let legacy_blob = encrypt(r#"{"entries":[]}"#, &legacy_key).unwrap();
        let mut legacy = Vec::new();
        legacy.extend_from_slice(&salt);
        legacy.extend_from_slice(&legacy_blob);
        let legacy_parsed = parse_vault(&legacy).unwrap();
        assert_eq!(legacy_parsed.version, 1);
        assert_eq!(legacy_parsed.kdf, "pbkdf2-sha256");
        assert_eq!(reencode_vault(&legacy_parsed, legacy_parsed.blob), legacy);
        // Plain saves keep the legacy format; KDF upgrades write v3.
        let legacy_key = derive_vault_key("LegacyPass123!", &legacy_parsed).unwrap();
        let rewritten =
            encrypt_vault_file(&legacy_parsed, &legacy_key, r#"{"entries":[]}"#).unwrap();
        let rewritten_parsed = parse_vault(&rewritten).unwrap();
        assert_eq!(
            rewritten_parsed.version, 1,
            "plain saves keep the legacy format"
        );
        assert_eq!(
            decrypt_vault_blob(&rewritten_parsed, &legacy_key).unwrap(),
            r#"{"entries":[]}"#
        );
        assert_eq!(
            new_argon2_vault_blob("LegacyPass123!", r#"{"entries":[]}"#).unwrap()[4],
            VAULT_FORMAT_LATEST
        );

        // Truncated / unsupported headers are rejected
        assert_eq!(
            parse_vault(&blob[..60]).unwrap_err().code(),
            "VAULT_CORRUPTED"
        );
        let mut bad_version = blob.clone();
        bad_version[4] = 9;
        assert_eq!(
            parse_vault(&bad_version).unwrap_err().code(),
            "VAULT_CORRUPTED"
        );
        let mut bad_params = blob.clone();
        bad_params[8..12].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            parse_vault(&bad_params).unwrap_err().code(),
            "VAULT_CORRUPTED"
        );

        // Crafted headers requesting excessive memory/CPU must be rejected
        // before any key derivation is attempted.
        let with_params = |m_cost: u32, t_cost: u32, p_cost: u32| -> Vec<u8> {
            let mut crafted = blob.clone();
            crafted[8..12].copy_from_slice(&m_cost.to_be_bytes());
            crafted[12..16].copy_from_slice(&t_cost.to_be_bytes());
            crafted[16..20].copy_from_slice(&p_cost.to_be_bytes());
            crafted
        };
        for (m_cost, t_cost, p_cost) in [
            (4 * 1024 * 1024u32, 2u32, 1u32), // 4 GiB memory request
            (u32::MAX, u32::MAX, u32::MAX),
            (19_456, 100, 1),    // too many passes
            (19_456, 2, 64),     // too many lanes
            (256 * 1024, 10, 1), // exceeds combined work cap
        ] {
            assert_eq!(
                parse_vault(&with_params(m_cost, t_cost, p_cost))
                    .unwrap_err()
                    .code(),
                "VAULT_CORRUPTED"
            );
        }
        // Upper boundary within the cap still parses.
        let ok = with_params(256 * 1024, 8, 4);
        assert_eq!(parse_vault(&ok).unwrap().m_cost, 256 * 1024);
    }

    #[test]
    fn test_decrypt_fuzz_malformed_inputs() {
        let salt = [0x11u8; SALT_BYTES];
        let key = derive_key("FuzzTestPassword2026!", &salt);

        // 1. All boundary lengths from 0..=64 with deterministic pseudo-random bytes (xorshift64)
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_byte = || -> u8 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        };

        for len in 0..=64 {
            for _ in 0..16 {
                let input: Vec<u8> = (0..len).map(|_| next_byte()).collect();
                let res = std::panic::catch_unwind(|| decrypt(&input, &key));
                assert!(res.is_ok(), "decrypt() panicked for len={}", len);
                let inner = res.unwrap();
                assert!(inner.is_err());
                if len < NONCE_BYTES + 16 {
                    assert_eq!(inner.unwrap_err().code(), "VAULT_CORRUPTED");
                } else {
                    assert_eq!(inner.unwrap_err().code(), "AUTH_FAILED");
                }
            }
        }

        // 2. Larger random fuzz payloads up to 512 bytes
        for i in 0..500 {
            let len = 65 + (i * 13) % 448;
            let input: Vec<u8> = (0..len).map(|_| next_byte()).collect();
            let res = std::panic::catch_unwind(|| decrypt(&input, &key));
            assert!(
                res.is_ok(),
                "decrypt() panicked on large fuzz payload {}",
                i
            );
            assert!(res.unwrap().is_err());
        }

        // 3. Truncations and single-bit flips across every offset of a valid ciphertext
        let valid = encrypt(r#"{"entries":[{"id":"1","key":"test-key"}]}"#, &key).unwrap();
        for cut in 0..valid.len() {
            let truncated = &valid[..cut];
            let res = std::panic::catch_unwind(|| decrypt(truncated, &key));
            assert!(res.is_ok(), "decrypt() panicked on truncation at {}", cut);
            assert!(res.unwrap().is_err());
        }
        for pos in 0..valid.len() {
            let mut mutated = valid.clone();
            mutated[pos] ^= 0x01;
            let res = std::panic::catch_unwind(|| decrypt(&mutated, &key));
            assert!(res.is_ok(), "decrypt() panicked on bitflip at {}", pos);
            assert!(res.unwrap().is_err());
        }

        // 4. Valid AES-GCM ciphertext wrapping invalid UTF-8 bytes must return VAULT_CORRUPTED
        let cipher = Aes256Gcm::new_from_slice(&*key).unwrap();
        let nonce_bytes = [0xAAu8; NONCE_BYTES];
        let nonce = Nonce::from_slice(&nonce_bytes);
        let invalid_utf8 = [0xFFu8, 0xFE, 0x80, 0xC0];
        let ct = cipher.encrypt(nonce, invalid_utf8.as_ref()).unwrap();
        let mut malformed_utf8_blob = Vec::with_capacity(NONCE_BYTES + ct.len());
        malformed_utf8_blob.extend_from_slice(&nonce_bytes);
        malformed_utf8_blob.extend_from_slice(&ct);
        let utf8_err = decrypt(&malformed_utf8_blob, &key).unwrap_err();
        assert_eq!(utf8_err.code(), "VAULT_CORRUPTED");
    }
}
