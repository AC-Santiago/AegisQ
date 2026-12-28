//! Encrypted keys written by other versions and by another implementation. See
//! `data/make_keys.py`.

use aegisq::hazmat::{kem, key_wrap, pem};
use aegisq::{AegisQError, SecretKey, SecurityLevel};

const PASSWORD: &str = "contraseña de prueba";

macro_rules! key {
    ($name:literal) => {
        (
            $name,
            [
                include_str!(concat!("data/keys/", $name, "-512.key")),
                include_str!(concat!("data/keys/", $name, "-768.key")),
                include_str!(concat!("data/keys/", $name, "-1024.key")),
            ],
        )
    };
}

const V1: [(&str, [&str; 3]); 4] = [
    key!("v1-1.5.1"),
    key!("v1-1.6.0"),
    key!("v1-1.7.0"),
    key!("v1-1.8.0"),
];
const V2: (&str, [&str; 3]) = key!("v2");

fn expected(level: SecurityLevel) -> Vec<u8> {
    let d = std::array::from_fn(|i| i as u8);
    let z = std::array::from_fn(|i| 32 + i as u8);
    let keys = kem::generate_keypair_deterministic(&d, &z, level);
    keys.secret_key.to_vec()
}

fn blob(text: &str) -> Vec<u8> {
    pem::decode(pem::ENCRYPTED_SECRET_KEY, text).unwrap()
}

#[test]
fn reads_the_keys_of_every_version() {
    for (name, texts) in V1.into_iter().chain([V2]) {
        for (text, level) in texts.into_iter().zip(SecurityLevel::all().iter().copied()) {
            let blob = blob(text);
            assert_eq!(blob[4], if name == "v2" { 2 } else { 1 });
            let (key, found) = key_wrap::unwrap_secret_key(&blob, PASSWORD.as_bytes()).unwrap();
            assert_eq!((&key[..], found), (&expected(level)[..], level), "{name}");
            assert_eq!(SecretKey::encrypted_pem_level(text), Ok(level), "{name}");
        }
    }
}

/// Python accepted an empty password up to 1.9.
#[test]
fn reads_keys_saved_with_an_empty_password_but_does_not_write_them() {
    for text in [
        include_str!("data/keys/empty-1.8.0.key"),
        include_str!("data/keys/empty-1.9.1.key"),
    ] {
        let (key, level) = key_wrap::unwrap_secret_key(&blob(text), b"").unwrap();
        assert_eq!(key[..], expected(level)[..]);
        let result = key_wrap::wrap_secret_key(&key, b"", level);
        assert!(matches!(result, Err(AegisQError::InvalidParameter(_))));
    }
}

#[test]
fn a_wrong_password_and_an_altered_file_give_the_same_error() {
    for (name, texts) in [V1[3], V2] {
        let good = blob(texts[0]);
        let mut altered = good.clone();
        *altered.last_mut().unwrap() ^= 1;
        for (blob, password) in [(&good, "other"), (&altered, PASSWORD)] {
            let result = key_wrap::unwrap_secret_key(blob, password.as_bytes());
            assert_eq!(result, Err(AegisQError::DecryptionFailed), "{name}");
        }
    }
}

#[test]
fn a_v2_key_cannot_be_passed_off_as_v1() {
    let mut blob = blob(V2.1[0]);
    blob[4] = 1;
    let result = key_wrap::unwrap_secret_key(&blob, PASSWORD.as_bytes());
    assert_eq!(result, Err(AegisQError::DecryptionFailed));
}

#[test]
fn a_v1_key_with_another_level_or_size_is_not_recognized() {
    let good = blob(V1[3].1[0]);
    for level in [1, 2, 3] {
        let mut altered = good.clone();
        altered[5] = level;
        assert!(key_wrap::wrapped_level(&altered).is_err());
    }
    for end in 0..good.len() {
        assert!(key_wrap::wrapped_level(&good[..end]).is_err());
        assert!(key_wrap::unwrap_secret_key(&good[..end], PASSWORD.as_bytes()).is_err());
    }
}

/// Saving a key read from an old file is how it moves to v2.
#[test]
fn saving_writes_v2_with_a_new_salt_and_nonce() {
    let key = SecretKey::from_encrypted_pem(V1[3].1[0], PASSWORD.as_bytes()).unwrap();
    let [a, b] = [(); 2].map(|()| blob(&key.to_encrypted_pem(b"new").unwrap()));
    // Version 2, ML-KEM-512, 64 MiB, 3 passes and 1 lane.
    assert_eq!(a[..12], *b"AQPK\x02\x00\x00\x01\x00\x00\x03\x01");
    assert_eq!(a[..12], b[..12]);
    assert_ne!(a[12..28], b[12..28], "salt");
    assert_ne!(a[28..40], b[28..40], "nonce");
    assert_ne!(a[40..], b[40..], "ciphertext");
    let (read, _) = key_wrap::unwrap_secret_key(&a, b"new").unwrap();
    assert_eq!(read[..], expected(SecurityLevel::MlKem512)[..]);
}
