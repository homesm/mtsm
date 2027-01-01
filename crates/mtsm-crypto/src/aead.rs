//! AES-128-CCM with a 13-byte nonce and a 16-byte tag (Matter Core spec 3.6): the message
//! encryption of secure sessions.
//!
//! [`Cipher`] keeps the expanded key (352 bytes with AES instructions on x86-64, up to about
//! 0.7 KiB with the software AES of other targets); the free functions expand the 16-byte key on
//! every call instead, which costs a little CPU and no memory. Sessions that are idle most of the
//! time are best kept as raw keys. The `*_in_place` forms work on the caller's buffer and
//! allocate nothing.

use ccm::aead::AeadInOut;
use ccm::aead::array::Array;
use ccm::consts::{U13, U16};
use ccm::{KeyInit, Nonce, Tag};

use crate::{Error, Result};

pub const KEY_LEN: usize = 16;
pub const NONCE_LEN: usize = 13;
pub const TAG_LEN: usize = 16;
/// The longest message a 13-byte nonce allows (the CCM length field is 2 bytes).
pub const MAX_MESSAGE_LEN: usize = 0xffff;

type Ccm = ccm::Ccm<aes::Aes128, U16, U13>;

/// An AES-128-CCM key ready for use.
#[derive(Clone)]
pub struct Cipher(Ccm);

impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("aead::Cipher")
    }
}

impl Cipher {
    pub fn new(key: &[u8; KEY_LEN]) -> Cipher {
        Cipher(Ccm::new(&Array::from(*key)))
    }

    /// Encrypts `buf` in place and returns the tag.
    pub fn encrypt_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; TAG_LEN]> {
        if buf.len() > MAX_MESSAGE_LEN || aad.len() > MAX_MESSAGE_LEN {
            return Err(Error::TooLong);
        }
        let n: Nonce<U13> = Array::from(*nonce);
        let tag = self
            .0
            .encrypt_inout_detached(&n, aad, buf.into())
            .map_err(|_| Error::TooLong)?;
        Ok(tag.into())
    }

    /// Checks `tag` and decrypts `buf` in place. On failure `buf` holds no plaintext.
    pub fn decrypt_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<()> {
        if buf.len() > MAX_MESSAGE_LEN || aad.len() > MAX_MESSAGE_LEN {
            return Err(Error::TooLong);
        }
        let n: Nonce<U13> = Array::from(*nonce);
        let t: Tag<U16> = Array::from(*tag);
        self.0
            .decrypt_inout_detached(&n, aad, buf.into(), &t)
            .map_err(|_| Error::Decrypt)
    }

    /// Encrypts `buf` in place and appends the tag.
    pub fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        let tag = self.encrypt_in_place(nonce, aad, buf)?;
        buf.extend_from_slice(&tag);
        Ok(())
    }

    /// Checks and removes the tag at the end of `buf`, decrypting the rest in place.
    pub fn open(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        let len = buf.len().checked_sub(TAG_LEN).ok_or(Error::Decrypt)?;
        let (msg, tag) = buf.split_at_mut(len);
        let tag: [u8; TAG_LEN] = (&*tag).try_into().map_err(|_| Error::Decrypt)?;
        self.decrypt_in_place(nonce, aad, msg, &tag)?;
        buf.truncate(len);
        Ok(())
    }

    /// `ciphertext || tag` of `plaintext`.
    pub fn encrypt(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(plaintext.len() + TAG_LEN);
        buf.extend_from_slice(plaintext);
        self.seal(nonce, aad, &mut buf)?;
        Ok(buf)
    }

    /// The plaintext of `ciphertext || tag`.
    pub fn decrypt(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>> {
        let mut buf = ciphertext_and_tag.to_vec();
        self.open(nonce, aad, &mut buf)?;
        Ok(buf)
    }
}

/// `ciphertext || tag` of `plaintext` under `key`.
pub fn encrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    Cipher::new(key).encrypt(nonce, aad, plaintext)
}

/// The plaintext of `ciphertext || tag`, or [`Error::Decrypt`] if the tag does not match.
pub fn decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>> {
    Cipher::new(key).decrypt(nonce, aad, ciphertext_and_tag)
}

/// Encrypts `buf` in place; returns the tag.
pub fn encrypt_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN]> {
    Cipher::new(key).encrypt_in_place(nonce, aad, buf)
}

/// Checks `tag` and decrypts `buf` in place.
pub fn decrypt_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<()> {
    Cipher::new(key).decrypt_in_place(nonce, aad, buf, tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{hex, hex_array};

    // connectedhomeip src/crypto/tests/AES_CCM_128_test_vectors.h (Matter vectors).
    const VECTORS: &[(&str, &str, &str, &str, &str, &str)] = &[
        // key, nonce, aad, plaintext, ciphertext, tag
        (
            "0953fa93e7caac9638f58820220a398e",
            "00800000011201000012345678",
            "",
            "fffd034b50057e400000010000",
            "b5e5bfdacbaf6cb7fb6bff871f",
            "b0d6dd827d35bf372fa6425dcd17d356",
        ),
        (
            "63964771734fbd76e3b40519d1d94a48",
            "010007080d1234973612345677",
            "f4a002c7fb1e4ca0a469a021de0db875",
            "ea0a00576f726c64",
            "de1547118463123e",
            "14604c1ddb4f5987064b1736f3923962",
        ),
        (
            "08b0da255d2083808a1b4d367090bacc",
            "777828b13679a9e2ca89568233",
            "c5",
            "",
            "",
            "0a93ec4a8ff33964f58005868a868856",
        ),
        (
            "08b0da255d2083808a1b4d367090bacc",
            "777828b13679a9e2ca89568233",
            "c5",
            "e9b47fc238d5a91c04bf7e6d8392fa47b0ae16c2d9f84c71ad3507b2e1f6903aa4d1cf821a9b4c1d",
            "1a191848852f34a99f3144d296ada40dea9a88a97feef82fd3e5a9360eb839bf98c08990b68d17da",
            "d4a8dcb362adc0b11d4b6a6f117c49db",
        ),
        (
            "404142434445464748494a4b4c4d4e4f",
            "101112131415161718191a1b1c",
            "",
            "",
            "",
            "32d6f8243a26d0bd98d01b0f448e7773",
        ),
    ];

    #[test]
    fn chip_vectors() {
        for (key, nonce, aad, pt, ct, tag) in VECTORS {
            let key: [u8; 16] = hex_array(key);
            let nonce: [u8; 13] = hex_array(nonce);
            let aad = hex(aad);
            let pt = hex(pt);
            let mut expected = hex(ct);
            expected.extend_from_slice(&hex(tag));
            let sealed = encrypt(&key, &nonce, &aad, &pt).unwrap();
            assert_eq!(sealed, expected);
            assert_eq!(decrypt(&key, &nonce, &aad, &sealed).unwrap(), pt);

            let mut buf = pt.clone();
            let t = encrypt_in_place(&key, &nonce, &aad, &mut buf).unwrap();
            assert_eq!(buf, hex(ct));
            assert_eq!(t.to_vec(), hex(tag));
            decrypt_in_place(&key, &nonce, &aad, &mut buf, &t).unwrap();
            assert_eq!(buf, pt);
        }
    }

    #[test]
    fn tampering_is_detected() {
        let key = [7u8; 16];
        let nonce = [1u8; 13];
        let mut sealed = encrypt(&key, &nonce, b"hdr", b"hello world").unwrap();
        assert_eq!(sealed.len(), 11 + TAG_LEN);
        assert_eq!(decrypt(&key, &nonce, b"hdr2", &sealed), Err(Error::Decrypt));
        let mut other_nonce = nonce;
        other_nonce[0] ^= 1;
        assert_eq!(decrypt(&key, &other_nonce, b"hdr", &sealed), Err(Error::Decrypt));
        sealed[0] ^= 0x80;
        assert_eq!(decrypt(&key, &nonce, b"hdr", &sealed), Err(Error::Decrypt));
        assert_eq!(decrypt(&key, &nonce, b"hdr", &sealed[..10]), Err(Error::Decrypt));
        assert_eq!(decrypt(&key, &nonce, b"", &[]), Err(Error::Decrypt));
    }

    #[test]
    fn seal_open_reuses_buffer() {
        let c = Cipher::new(&[3u8; 16]);
        let nonce = [9u8; 13];
        let mut buf = b"payload".to_vec();
        c.seal(&nonce, b"aad", &mut buf).unwrap();
        assert_eq!(buf.len(), 7 + TAG_LEN);
        c.open(&nonce, b"aad", &mut buf).unwrap();
        assert_eq!(buf, b"payload");
        let big = vec![0u8; MAX_MESSAGE_LEN + 1];
        assert_eq!(c.encrypt(&nonce, b"", &big), Err(Error::TooLong));
    }
}
