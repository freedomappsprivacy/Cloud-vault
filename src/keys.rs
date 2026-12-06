//! The passwords of an open vault plus their v3 keyrings.
//! Everything is wiped when the last reference is dropped (on lock).

use crate::crypto3::{Keyring, KIND_FILE, KIND_INDEX};
use crate::index::Passwords;
use std::sync::Arc;
use zeroize::Zeroizing;

pub struct Creds {
    pw1: Zeroizing<Vec<u8>>,
    pw2: Zeroizing<Vec<u8>>,
    pw3: Zeroizing<Vec<u8>>,
    pub files: Keyring,
    pub index: Keyring,
}

pub type Shared = Arc<Creds>;

impl Creds {
    pub fn new(pw1: &[u8], pw2: &[u8], pw3: &[u8]) -> Shared {
        Arc::new(Creds {
            files: Keyring::new(KIND_FILE, &[pw1, pw2]),
            index: Keyring::new(KIND_INDEX, &[pw1, pw2, pw3]),
            pw1: Zeroizing::new(pw1.to_vec()),
            pw2: Zeroizing::new(pw2.to_vec()),
            pw3: Zeroizing::new(pw3.to_vec()),
        })
    }

    /// Raw passwords, for the old v1/v2 formats.
    pub fn passwords(&self) -> Passwords<'_> {
        Passwords { pw1: &self.pw1, pw2: &self.pw2, pw3: &self.pw3 }
    }

    pub fn has_pw3(&self) -> bool {
        !self.pw3.is_empty()
    }
}
