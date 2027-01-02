//! Randomness from the operating system (`getrandom`): nonces, ephemeral keys, session ids.
//!
//! The infallible functions retry a failing OS generator a few times and then abort the
//! process: without randomness no key, nonce or session can be made safely, and carrying on
//! with predictable values would be worse than stopping. [`try_fill`] reports the failure
//! instead, for callers that can do something useful with it.

use crate::{Error, Result};

/// Attempts before [`fill`] gives up on the OS generator.
const ATTEMPTS: usize = 3;

/// Fills `buf` with random bytes, or reports that the OS generator failed.
pub fn try_fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Random)
}

/// Fills `buf` with random bytes. Aborts the process if the OS generator keeps failing.
pub fn fill(buf: &mut [u8]) {
    for _ in 0..ATTEMPTS {
        if getrandom::fill(buf).is_ok() {
            return;
        }
    }
    eprintln!("mtsm-crypto: the operating system random number generator failed; stopping");
    std::process::abort();
}

/// `N` random bytes.
pub fn array<const N: usize>() -> [u8; N] {
    let mut a = [0u8; N];
    fill(&mut a);
    a
}

pub fn u16() -> u16 {
    u16::from_le_bytes(array())
}

pub fn u32() -> u32 {
    u32::from_le_bytes(array())
}

pub fn u64() -> u64 {
    u64::from_le_bytes(array())
}

#[cfg(test)]
mod tests {
    #[test]
    fn random_values_differ() {
        let a: [u8; 32] = super::array();
        let b: [u8; 32] = super::array();
        assert_ne!(a, b);
        assert_ne!(super::u64(), super::u64());
        let mut buf = [0u8; 16];
        super::try_fill(&mut buf).unwrap();
        assert_ne!(buf, [0u8; 16]);
    }
}
