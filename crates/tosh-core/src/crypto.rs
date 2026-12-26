use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use data_encoding::{BASE32_NOPAD, BASE64};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Error, Result};

pub type Key = Zeroizing<[u8; 32]>;

const AAD: &[u8] = b"tosh-vault-v1";

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Sealed {
    nonce: String,
    data: String,
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    // Without a working OS random source nothing here can be secure.
    getrandom::fill(&mut bytes).expect("OS random source unavailable");
    bytes
}

/// Argon2id with 64 MiB and 3 passes: slow to guess, still quick on a phone.
pub fn derive(secret: &str, salt: &[u8]) -> Result<Key> {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|_| Error::Corrupt)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(secret.as_bytes(), salt, key.as_mut())
        .map_err(|_| Error::Corrupt)?;
    Ok(key)
}

pub fn seal(key: &Key, plain: &[u8]) -> Result<Sealed> {
    let nonce = random::<24>();
    let data = XChaCha20Poly1305::new(key.as_ref().into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad: AAD })
        .map_err(|_| Error::Corrupt)?;
    Ok(Sealed {
        nonce: BASE64.encode(&nonce),
        data: BASE64.encode(&data),
    })
}

pub fn open(key: &Key, sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>> {
    let nonce = decode(&sealed.nonce)?;
    if nonce.len() != 24 {
        return Err(Error::Corrupt);
    }
    let data = decode(&sealed.data)?;
    XChaCha20Poly1305::new(key.as_ref().into())
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: &data, aad: AAD })
        .map(Zeroizing::new)
        .map_err(|_| Error::WrongSecret)
}

pub fn decode(text: &str) -> Result<Vec<u8>> {
    BASE64.decode(text.as_bytes()).map_err(|_| Error::Corrupt)
}

pub fn new_recovery_key() -> String {
    let raw = Zeroizing::new(BASE32_NOPAD.encode(Zeroizing::new(random::<20>()).as_ref()));
    let groups: Vec<&str> = (0..raw.len()).step_by(4).map(|i| &raw[i..i + 4]).collect();
    groups.join("-")
}

pub fn normalise_recovery_key(input: &str) -> Zeroizing<String> {
    // Sized up front, so that growing leaves no copies behind.
    let mut key = Zeroizing::new(String::with_capacity(input.len() * 2));
    for (at, c) in input.chars().filter(char::is_ascii_alphanumeric).enumerate() {
        if at > 0 && at % 4 == 0 {
            key.push('-');
        }
        key.push(c.to_ascii_uppercase());
    }
    key
}
