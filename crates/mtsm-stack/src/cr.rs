//! The few cryptographic calls the stack makes, in one place, over `mtsm-crypto`.

use crate::error::{Error, Result};

pub fn random<const N: usize>() -> [u8; N] {
    mtsm_crypto::rand::array::<N>()
}

pub fn random_u16() -> u16 {
    mtsm_crypto::rand::u16()
}

pub fn random_u32() -> u32 {
    mtsm_crypto::rand::u32()
}

pub fn random_u64() -> u64 {
    mtsm_crypto::rand::u64()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    mtsm_crypto::sha256(data)
}

pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    mtsm_crypto::sha256_parts(parts)
}

pub fn hkdf<const N: usize>(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; N] {
    mtsm_crypto::hkdf_sha256_array::<N>(ikm, salt, info)
}

pub fn encrypt(key: &[u8; 16], nonce: &[u8; 13], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    mtsm_crypto::aead::encrypt(key, nonce, aad, plaintext).map_err(|e| Error::Crypto(e.to_string()))
}

pub fn decrypt(key: &[u8; 16], nonce: &[u8; 13], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    mtsm_crypto::aead::decrypt(key, nonce, aad, ciphertext).map_err(|e| Error::Crypto(e.to_string()))
}
