//! The public API as an external crate sees it.

use aegisq_core::{
    AegisQError, PublicKey, SecretKey, SecurityLevel, StreamDecryptor, StreamEncryptor,
};

/// Capsule, base nonce and chunk size of an ML-KEM-512 stream.
const HEADER_512: usize = 768 + 12 + 4;

fn encrypt_stream(key: &PublicKey, pieces: &[&[u8]]) -> Vec<u8> {
    let mut encryptor = StreamEncryptor::new(key).unwrap();
    let mut out = Vec::new();
    for piece in pieces {
        out.extend(encryptor.update(piece).unwrap());
    }
    out.extend(encryptor.finalize().unwrap());
    out
}

fn decrypt_stream(key: &SecretKey, data: &[u8], piece: usize) -> Result<Vec<u8>, AegisQError> {
    let mut decryptor = StreamDecryptor::new(key);
    let mut out = Vec::new();
    for piece in data.chunks(piece) {
        out.extend(decryptor.update(piece)?);
    }
    decryptor.finalize()?;
    Ok(out)
}

#[test]
fn package_and_keys_roundtrip_at_every_level() {
    for &level in SecurityLevel::all() {
        let secret = SecretKey::generate(level).unwrap();
        let public = PublicKey::from_pem(&secret.public_key().to_pem()).unwrap();
        assert_eq!(public, secret.public_key());
        assert_eq!(public.level(), level);

        let pem = secret.to_encrypted_pem(b"password").unwrap();
        let loaded = SecretKey::from_encrypted_pem(&pem, b"password").unwrap();
        assert_eq!(loaded.level(), level);
        assert_eq!(
            loaded.decrypt(&public.encrypt(b"x").unwrap()).unwrap(),
            b"x"
        );
        assert_eq!(
            SecretKey::from_encrypted_pem(&pem, b"other").unwrap_err(),
            AegisQError::DecryptionFailed
        );
    }
}

#[test]
fn public_key_rejects_wrong_sizes_and_unreduced_coefficients() {
    let valid = SecretKey::generate(SecurityLevel::MlKem512)
        .unwrap()
        .public_key();
    assert!(PublicKey::from_bytes(&valid.as_bytes()[1..]).is_err());

    // 3328 = q - 1 is the largest valid coefficient, in either half of the 3 bytes.
    for (encoded, accepted) in [
        ([0x00, 0x0d, 0x00], true),
        ([0x01, 0x0d, 0x00], false),
        ([0x00, 0x00, 0xd0], true),
        ([0x00, 0x10, 0xd0], false),
    ] {
        let mut bytes = valid.as_bytes().to_vec();
        bytes[765..768].copy_from_slice(&encoded);
        assert_eq!(PublicKey::from_bytes(&bytes).is_ok(), accepted);
    }
}

#[test]
fn damaged_secret_key_is_rejected_only_with_the_right_password() {
    let pem = include_str!("data/damaged-secret-key-512.pem");
    assert!(matches!(
        SecretKey::from_encrypted_pem(pem, b"fixture"),
        Err(AegisQError::InvalidParameter(_))
    ));
    assert_eq!(
        SecretKey::from_encrypted_pem(pem, b"wrong").unwrap_err(),
        AegisQError::DecryptionFailed
    );
}

#[test]
fn empty_password_is_rejected() {
    let secret = SecretKey::generate(SecurityLevel::MlKem512).unwrap();
    assert!(matches!(
        secret.to_encrypted_pem(b""),
        Err(AegisQError::InvalidParameter(_))
    ));
}

#[test]
fn debug_does_not_print_the_secret_key() {
    let secret = SecretKey::generate(SecurityLevel::MlKem512).unwrap();
    assert_eq!(format!("{secret:?}"), "SecretKey { level: MlKem512, .. }");
}

#[test]
fn stream_does_not_depend_on_how_data_is_split() {
    let secret = SecretKey::generate(SecurityLevel::MlKem512).unwrap();
    let public = secret.public_key();
    let data: Vec<u8> = (0..150_000u32).map(|i| i as u8).collect();

    // The empty piece in the middle must not end the stream.
    let stream = encrypt_stream(
        &public,
        &[&data[..10], b"", &data[10..70_000], &data[70_000..]],
    );
    for piece in [997, 65_536, stream.len()] {
        assert_eq!(decrypt_stream(&secret, &stream, piece).unwrap(), data);
    }

    let exact = encrypt_stream(&public, &[&data[..65_536]]);
    assert_eq!(
        decrypt_stream(&secret, &exact, 1000).unwrap(),
        &data[..65_536]
    );
    assert_eq!(
        decrypt_stream(&secret, &encrypt_stream(&public, &[]), 1).unwrap(),
        b""
    );
}

#[test]
fn stream_rejects_truncation_trailing_data_and_tampering() {
    let secret = SecretKey::generate(SecurityLevel::MlKem512).unwrap();
    let stream = encrypt_stream(&secret.public_key(), &[b"payload"]);

    for end in 0..stream.len() {
        assert_eq!(
            decrypt_stream(&secret, &stream[..end], 64),
            Err(AegisQError::DecryptionFailed),
            "truncated at {end}"
        );
    }
    for extra in [1, 4, 20] {
        let mut longer = stream.clone();
        longer.resize(stream.len() + extra, 0);
        for piece in [1, longer.len()] {
            assert!(decrypt_stream(&secret, &longer, piece).is_err());
        }
    }
    for at in [
        0,
        HEADER_512 - 5,
        HEADER_512,
        HEADER_512 + 4,
        stream.len() - 1,
    ] {
        let mut altered = stream.clone();
        altered[at] ^= 1;
        assert!(decrypt_stream(&secret, &altered, 64).is_err(), "byte {at}");
    }
}

#[test]
fn stream_decryptor_stays_failed() {
    let secret = SecretKey::generate(SecurityLevel::MlKem512).unwrap();
    let mut stream = encrypt_stream(&secret.public_key(), &[b"payload"]);
    stream[HEADER_512 + 4] ^= 1;

    let mut decryptor = StreamDecryptor::new(&secret);
    assert!(decryptor.update(&stream).is_err());
    assert!(decryptor.update(b"").is_err());
    assert!(decryptor.finalize().is_err());
}
