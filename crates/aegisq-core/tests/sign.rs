//! The public signature API as an external crate sees it.

use aegisq::{AegisQError, PublicKey, SecretKey, SecurityLevel};
use aegisq::{SignatureLevel, SigningKey, StreamSigner, StreamVerifier, VerifyingKey};

const INVALID: Result<(), AegisQError> = Err(AegisQError::InvalidSignature);

#[test]
fn levels_have_the_names_order_and_sizes_of_fips_204() {
    let levels = SignatureLevel::all().iter();
    let table: Vec<_> = levels
        .map(|l| (l.name(), l.verifying_key_size(), l.signature_size()))
        .collect();
    assert_eq!(
        table,
        [
            ("ML-DSA-44", 1312, 2420),
            ("ML-DSA-65", 1952, 3309),
            ("ML-DSA-87", 2592, 4627),
        ]
    );
    assert_eq!(SignatureLevel::default(), SignatureLevel::MlDsa65);
}

#[test]
fn a_signature_is_valid_only_for_its_message_context_and_key() {
    for &level in SignatureLevel::all() {
        let key = SigningKey::generate(level).unwrap();
        let public = VerifyingKey::from_pem(&key.verifying_key().to_pem()).unwrap();
        assert_eq!(&public, key.verifying_key());
        assert_eq!((public.level(), key.level()), (level, level));

        let signature = key.sign(b"message", b"context").unwrap();
        assert_eq!(signature.len(), level.signature_size());
        assert_eq!(public.verify(b"message", &signature, b"context"), Ok(()));
        assert_eq!(public.verify(b"messagE", &signature, b"context"), INVALID);
        assert_eq!(public.verify(b"message", &signature, b""), INVALID);
        // The boundary between the context and the message is signed.
        assert_eq!(public.verify(b"tmessage", &signature, b"contex"), INVALID);
        let other = SigningKey::generate(level).unwrap();
        let other = other.verifying_key();
        assert_eq!(other.verify(b"message", &signature, b"context"), INVALID);

        // New randomness each time.
        assert_ne!(signature, key.sign(b"message", b"context").unwrap());
        // Any byte matters, and so does the size.
        for at in (0..signature.len()).step_by(7).chain([signature.len() - 1]) {
            let mut altered = signature.clone();
            altered[at] ^= 1;
            let result = public.verify(b"message", &altered, b"context");
            assert_eq!(result, INVALID, "byte {at}");
        }
        let longer = [&signature[..], &[0]].concat();
        for resized in [&[], &signature[1..], &signature[..100], &longer] {
            assert_eq!(public.verify(b"message", resized, b"context"), INVALID);
        }
    }
}

#[test]
fn a_signature_does_not_depend_on_how_the_message_is_cut() {
    let message: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    for &level in SignatureLevel::all() {
        let key = SigningKey::generate(level).unwrap();
        let public = key.verifying_key();
        let verify = |message: &[u8], size, signature: &[u8], context| {
            let mut verifier = StreamVerifier::new(public, context).unwrap();
            message
                .chunks(size)
                .for_each(|piece| verifier.update(piece));
            verifier.verify(signature)
        };
        let whole = key.sign(&message, b"context").unwrap();
        for size in [1, 136, 4099, 65_536, 200_000] {
            let mut signer = StreamSigner::new(&key, b"context").unwrap();
            message.chunks(size).for_each(|piece| signer.update(piece));
            let signature = signer.sign().unwrap();
            assert_eq!(public.verify(&message, &signature, b"context"), Ok(()));
            assert_eq!(verify(&message, 777, &signature, b"context"), Ok(()));
            assert_eq!(verify(&message, size, &whole, b"context"), Ok(()));

            assert_eq!(verify(&message, size, &whole, b"contexT"), INVALID);
            assert_eq!(verify(&message[1..], size, &whole, b"context"), INVALID);
            assert_eq!(
                verify(&message[..99_999], size, &whole, b"context"),
                INVALID
            );
            assert_eq!(verify(&message, size, &whole[1..], b"context"), INVALID);
        }
        // Without pieces, or with empty ones, the message is empty.
        let mut signer = StreamSigner::new(&key, b"").unwrap();
        signer.update(b"");
        assert_eq!(public.verify(b"", &signer.sign().unwrap(), b""), Ok(()));
        assert_eq!(verify(b"", 1, &key.sign(b"", b"").unwrap(), b""), Ok(()));
    }
}

#[test]
fn the_context_has_at_most_255_bytes() {
    let key = SigningKey::generate(SignatureLevel::MlDsa44).unwrap();
    let signature = key.sign(b"", &[1; 255]).unwrap();
    assert_eq!(
        key.verifying_key().verify(b"", &signature, &[1; 255]),
        Ok(())
    );
    let too_long = [1; 256];
    for result in [
        key.sign(b"", &too_long).map(|_| ()),
        key.verifying_key().verify(b"", &signature, &too_long),
        StreamSigner::new(&key, &too_long).map(|_| ()),
        StreamVerifier::new(key.verifying_key(), &too_long).map(|_| ()),
    ] {
        assert!(matches!(result, Err(AegisQError::InvalidParameter(_))));
    }
}

#[test]
fn a_saved_key_signs_as_before() {
    for &level in SignatureLevel::all() {
        let key = SigningKey::generate(level).unwrap();
        let pem = key.to_encrypted_pem(b"password").unwrap();
        let loaded = SigningKey::from_encrypted_pem(&pem, b"password").unwrap();
        assert_eq!(loaded.verifying_key(), key.verifying_key());
        let signature = loaded.sign(b"x", b"").unwrap();
        assert_eq!(key.verifying_key().verify(b"x", &signature, b""), Ok(()));
        assert_eq!(
            SigningKey::from_encrypted_pem(&pem, b"other").unwrap_err(),
            AegisQError::DecryptionFailed
        );
    }
    let key = SigningKey::generate(SignatureLevel::MlDsa44).unwrap();
    let empty = key.to_encrypted_pem(b"");
    assert!(matches!(empty, Err(AegisQError::InvalidParameter(_))));
}

#[test]
fn keys_of_one_kind_are_not_read_as_the_other() {
    let signing = SigningKey::generate(SignatureLevel::MlDsa44).unwrap();
    let secret = SecretKey::generate(SecurityLevel::MlKem512).unwrap();
    let verifying = signing.verifying_key();
    let not_a_key = |error| matches!(error, AegisQError::KeySerializationError(_));

    assert!(not_a_key(
        PublicKey::from_pem(&verifying.to_pem()).unwrap_err()
    ));
    assert!(not_a_key(
        VerifyingKey::from_pem(&secret.public_key().to_pem()).unwrap_err()
    ));
    assert!(PublicKey::from_bytes(verifying.as_bytes()).is_err());
    assert!(VerifyingKey::from_bytes(secret.public_key().as_bytes()).is_err());

    // Also if someone changes the text around the key.
    let relabel = |pem: String, from, to| pem.replace(from, to);
    let pem = relabel(signing.to_encrypted_pem(b"p").unwrap(), "ML-DSA", "ML-KEM");
    assert!(not_a_key(
        SecretKey::from_encrypted_pem(&pem, b"p").unwrap_err()
    ));
    assert!(not_a_key(SecretKey::encrypted_pem_level(&pem).unwrap_err()));
    let pem = relabel(secret.to_encrypted_pem(b"p").unwrap(), "ML-KEM", "ML-DSA");
    assert!(not_a_key(
        SigningKey::from_encrypted_pem(&pem, b"p").unwrap_err()
    ));
}

#[test]
fn debug_does_not_show_the_key() {
    let key = SigningKey::generate(SignatureLevel::MlDsa44).unwrap();
    let fingerprint = key.verifying_key().fingerprint();
    assert_eq!(
        format!("{key:?}"),
        format!(
            "SigningKey {{ verifying_key: VerifyingKey {{ level: MlDsa44, \
             fingerprint: \"{fingerprint}\" }}, .. }}"
        )
    );
}

#[test]
fn a_signed_package_proves_its_sender() {
    for (&level, &signature_level) in SecurityLevel::all().iter().zip(SignatureLevel::all()) {
        let recipient = SecretKey::generate(level).unwrap();
        let sender = SigningKey::generate(signature_level).unwrap();
        let verifying = sender.verifying_key();
        for message in [&b""[..], b"hello", &[7; 100_000]] {
            let public = recipient.public_key();
            let package = public.encrypt_signed(message, &sender).unwrap();
            let size = public.encrypt(message).unwrap().len() + signature_level.signature_size();
            assert_eq!(package.len(), size);
            let opened = recipient.decrypt_verified(&package, verifying);
            assert_eq!(opened.as_deref(), Ok(message));
        }
    }
}

#[test]
fn a_signed_package_is_not_taken_for_another() {
    let [recipient, other] =
        [(); 2].map(|()| SecretKey::generate(SecurityLevel::MlKem512).unwrap());
    let [sender, stranger] =
        [(); 2].map(|()| SigningKey::generate(SignatureLevel::MlDsa44).unwrap());
    let verifying = sender.verifying_key();
    let public = recipient.public_key();
    let signed = public.encrypt_signed(b"hello", &sender).unwrap();
    let failed = Err(AegisQError::DecryptionFailed);

    // The signature would appear as part of the message.
    assert_eq!(recipient.decrypt(&signed), failed);
    let unsigned = public.encrypt(&[7; 5000]).unwrap();
    assert_eq!(recipient.decrypt_verified(&unsigned, verifying), failed);
    assert_eq!(other.decrypt_verified(&signed, verifying), failed);

    let invalid = Err(AegisQError::InvalidSignature);
    let forged = public.encrypt_signed(b"hello", &stranger).unwrap();
    assert_eq!(recipient.decrypt_verified(&forged, verifying), invalid);
    let higher = SigningKey::generate(SignatureLevel::MlDsa87).unwrap();
    let result = recipient.decrypt_verified(&signed, higher.verifying_key());
    assert_eq!(result, invalid);

    for at in (0..signed.len()).step_by(11) {
        let mut altered = signed.clone();
        altered[at] ^= 1;
        assert_eq!(recipient.decrypt_verified(&altered, verifying), failed);
    }
    let short = recipient.decrypt_verified(&signed[..100], verifying);
    assert!(matches!(short, Err(AegisQError::InvalidParameter(_))));
}
