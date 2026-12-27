//! The public API as an external crate sees it.

use aegisq::{
    AegisQError, PublicKey, SecretKey, SecurityLevel, StreamDecryptor, StreamEncryptor, StreamInfo,
    StreamInspector,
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

fn inspect(data: &[u8], piece: usize) -> Result<StreamInfo, AegisQError> {
    let mut inspector = StreamInspector::new();
    for piece in data.chunks(piece) {
        inspector.update(piece)?;
    }
    inspector.finalize()
}

#[test]
fn level_names_are_stable() {
    let names: Vec<_> = SecurityLevel::all().iter().map(|l| l.name()).collect();
    assert_eq!(names, ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]);
}

#[test]
fn fingerprint_is_the_one_python_shows() {
    // hashlib.sha3_256(bytes(800)).hexdigest()[:16]
    let key = PublicKey::from_bytes(&[0; 800]).unwrap();
    assert_eq!(key.fingerprint(), "6a64bf64d2e3ea92");
}

#[test]
fn encrypted_key_tells_its_level_without_the_password() {
    for &level in SecurityLevel::all() {
        let secret = SecretKey::generate(level).unwrap();
        let pem = secret.to_encrypted_pem(b"password").unwrap();
        assert_eq!(SecretKey::encrypted_pem_level(&pem).unwrap(), level);

        for end in 0..pem.trim_end().len() {
            assert!(SecretKey::encrypted_pem_level(&pem[..end]).is_err());
        }
        assert!(SecretKey::encrypted_pem_level(&secret.public_key().to_pem()).is_err());
        let huge = pem.replacen(
            "\nQVFQSwI",
            &format!("\n{}QVFQSwI", "QVFQSwIB".repeat(1 << 20)),
            1,
        );
        assert!(SecretKey::encrypted_pem_level(&huge).is_err());

        // "QVFQSwIA", "...B" and "...C" are the magic, the version and levels 0, 1 and 2.
        // A level that is not the original one does not match the size.
        let digit_at = pem.find("QVFQSwI").unwrap() + 7;
        for digit in ["A", "B", "C", "D", "/"] {
            let mut altered = pem.clone();
            altered.replace_range(digit_at..=digit_at, digit);
            let result = SecretKey::encrypted_pem_level(&altered);
            assert_eq!(result.is_ok(), altered == pem);
        }
    }
}

#[test]
fn stream_is_recognized_at_every_level_without_a_key() {
    for &level in SecurityLevel::all() {
        let public = SecretKey::generate(level).unwrap().public_key();
        for len in [0, 1, 65_536, 150_000] {
            let stream = encrypt_stream(&public, &[&vec![7; len]]);
            for piece in [1, 997, stream.len()] {
                let info = inspect(&stream, piece).unwrap();
                assert_eq!(info.level, level);
                assert_eq!(info.plaintext_len, len as u64);
                assert!(info.complete);
            }
        }
    }
}

#[test]
fn inspector_reports_cut_streams_and_rejects_other_data() {
    let secret = SecretKey::generate(SecurityLevel::MlKem512).unwrap();
    let stream = encrypt_stream(&secret.public_key(), &[&[7; 70_000]]);
    let first_frame = HEADER_512 + 4 + 65_536 + 16;

    for end in (0..HEADER_512 + 8).chain([first_frame - 1]) {
        assert!(inspect(&stream[..end], 64).is_err(), "cut at {end}");
    }
    for end in (first_frame..first_frame + 30).chain([stream.len() - 20, stream.len() - 1]) {
        let info = inspect(&stream[..end], 1000).unwrap();
        assert!(!info.complete, "cut at {end}");
        assert_eq!(info.level, SecurityLevel::MlKem512);
    }

    let mut longer = stream.clone();
    longer.push(0);
    assert!(inspect(&longer, 1000).is_err());
    for byte in [0, b'a', 0xff] {
        assert!(inspect(&vec![byte; 1 << 20], 4096).is_err());
    }

    let mut inspector = StreamInspector::new();
    assert!(inspector.update(&[0xff; 4096]).is_err());
    assert!(inspector.update(&stream).is_err());
    assert!(inspector.finalize().is_err());
}

#[test]
fn inspector_does_not_authenticate() {
    let secret = SecretKey::generate(SecurityLevel::MlKem512).unwrap();
    let mut stream = encrypt_stream(&secret.public_key(), &[b"payload"]);
    stream[HEADER_512 + 4] ^= 1;
    assert!(inspect(&stream, 64).unwrap().complete);
    assert!(decrypt_stream(&secret, &stream, 64).is_err());
}
