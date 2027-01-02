//! After each operation, the stack of its thread is searched for known secrets.
//!
//! Another thread reads it through `/proc/self/mem`: only on Linux. Registers are not
//! covered. Only in release, because without optimizations the code uses more stack:
//! `cargo test --release -p aegisq --features hazmat --test stack`
#![cfg(all(target_os = "linux", not(debug_assertions)))]

#[allow(dead_code)]
#[path = "../src/stack.rs"]
mod stack;

use std::fs::File;
use std::hint::black_box;
use std::mem::{ManuallyDrop, MaybeUninit};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::thread::Builder;

use aegisq::hazmat::mldsa::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87, Q};
use aegisq::hazmat::mldsa::{self, encode, poly::ntt_all};
use aegisq::hazmat::mlkem::math::poly::Poly;
use aegisq::hazmat::{hybrid, kem, key_wrap, pem, stream};
use aegisq::{SecretKey, SecurityLevel, SignatureLevel, SigningKey, StreamSigner};
use aes_gcm::{Aes256Gcm, KeyInit};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use sha3::{Digest, Sha3_256, Sha3_512};
use stack::STACK_SIZE;

const PASSWORD: &[u8] = "contraseña de prueba".as_bytes();

/// Not inlined, so that all that `operation` uses is below its caller.
#[inline(never)]
fn below<T>(operation: impl FnOnce() -> T) -> T {
    operation()
}

/// Runs `operation` in a new thread. Returns its result and the 1 MiB of stack below it.
fn stack_after<T: Send>(operation: impl FnOnce() -> T + Send) -> (T, Vec<u8>) {
    // Each stack is larger than the ones before, and than the 2 MiB of the test threads, so that
    // none is reused with old data.
    static SIZE: AtomicUsize = AtomicUsize::new(4 * 1024 * 1024);
    let size = SIZE.fetch_add(64 * 1024, Ordering::Relaxed);
    let (send, receive) = channel();
    let (done, wait) = channel::<()>();
    std::thread::scope(|scope| {
        let thread = move || {
            let here = 0u8;
            let result = below(operation);
            send.send((result, black_box(&raw const here) as u64))
                .unwrap();
            wait.recv().unwrap();
        };
        Builder::new()
            .stack_size(size)
            .spawn_scoped(scope, thread)
            .unwrap();
        let (result, here) = receive.recv().unwrap();
        let memory = File::open("/proc/self/mem").unwrap();
        let mut stack = vec![0; 1024 * 1024];
        let start = here - stack.len() as u64;
        memory.read_exact_at(&mut stack, start).unwrap();
        done.send(()).unwrap();
        (result, stack)
    })
}

#[derive(Default)]
struct Needles(Vec<(String, [u8; 16])>);

impl Needles {
    fn add(&mut self, name: &str, secret: &[u8]) {
        for (i, part) in secret.chunks_exact(16).enumerate() {
            self.0
                .push((format!("{name} {i}"), part.try_into().unwrap()));
        }
    }

    /// `key` and what AES-256-GCM expands from it, as this processor keeps it.
    fn add_aes(&mut self, name: &str, key: &[u8]) {
        #[inline(never)]
        fn expanded(key: &[u8], junk: u8) -> Vec<u8> {
            let mut cipher = Box::new(MaybeUninit::<Aes256Gcm>::uninit());
            let size = size_of::<Aes256Gcm>();
            let start = cipher.as_mut_ptr().cast::<u8>();
            // SAFETY: `start` has `size` bytes. The cipher is not dropped or used again, and
            // the bytes that it does not use are discarded below.
            unsafe {
                start.write_bytes(junk, size);
                cipher.write(Aes256Gcm::new_from_slice(key).unwrap());
                (0..size).map(|i| start.add(i).read_volatile()).collect()
            }
        }
        self.add(name, key);
        let (one, two) = (expanded(key, 0x55), expanded(key, 0xAA));
        // Not from the key, if another key gives the same.
        let other = expanded(&[9; 32], 0x55);
        for (i, (a, b)) in one.chunks_exact(16).zip(two.chunks_exact(16)).enumerate() {
            if a == b && !other.windows(16).any(|part| part == a) {
                self.0
                    .push((format!("{name}, expanded {i}"), a.try_into().unwrap()));
            }
        }
    }

    fn found(&self, stack: &[u8]) -> Vec<&str> {
        let is_found = |needle: &[u8; 16]| stack.windows(16).any(|window| window == needle);
        let found = self.0.iter().filter(|(_, needle)| is_found(needle));
        found.map(|(name, _)| name.as_str()).collect()
    }

    fn check<T: Send>(&self, name: &str, operation: impl FnOnce() -> T + Send) -> T {
        let (result, stack) = stack_after(operation);
        assert_eq!(self.found(&stack), [""; 0], "{name}");
        result
    }
}

#[test]
fn the_search_detects_a_copy() {
    let key: [u8; 32] = std::array::from_fn(|i| 7 * i as u8 + 1);
    let mut needles = Needles::default();
    needles.add_aes("key", &key);
    let (_, stack) = stack_after(|| {
        // Without its destructor, which clears it.
        black_box(&ManuallyDrop::new(Aes256Gcm::new_from_slice(&key).unwrap()));
    });
    assert!(
        needles.found(&stack).len() > 10,
        "{:?}",
        needles.found(&stack)
    );
}

#[test]
fn secrets_do_not_stay_on_the_stack() {
    for &level in SecurityLevel::all() {
        let d: [u8; 32] = std::array::from_fn(|i| 101 + i as u8);
        let z: [u8; 32] = std::array::from_fn(|i| 161 + i as u8);
        let m: [u8; 32] = std::array::from_fn(|i| 211 + i as u8);
        let keys = kem::generate_keypair_deterministic(&d, &z, level);
        let (pk, sk) = (&keys.public_key[..], &keys.secret_key[..]);
        let k = (pk.len() - 32) / 384;
        let sigma = Sha3_512::digest([&d[..], &[k as u8]].concat());
        let k_and_r = Sha3_512::digest([&m[..], &Sha3_256::digest(pk)].concat());

        let mut needles = Needles::default();
        needles.add("d", &d);
        needles.add("z", &z);
        needles.add("m", &m);
        needles.add("sigma", &sigma[32..]);
        needles.add("r", &k_and_r[32..]);
        needles.add_aes("shared secret", &k_and_r[..32]);
        needles.add("s, encoded", &sk[..k * 384]);
        for (i, bytes) in sk[..k * 384].chunks_exact(384).enumerate() {
            let poly = Poly::from_bytes(bytes.try_into().unwrap());
            let values = poly.coeffs().iter().flat_map(|c| c.value().to_ne_bytes());
            needles.add(&format!("s[{i}]"), &values.collect::<Vec<u8>>());
        }
        needles.add("password", PASSWORD);

        let at = |name: &str| format!("{name}, {level:?}");
        needles.check(&at("KeyGen"), || {
            drop(kem::generate_keypair_deterministic(&d, &z, level))
        });
        let (result, stack) = stack_after(|| {
            // Its copy of `m` is part of the result, which only the test vectors use.
            let result = Box::new(kem::encapsulate_deterministic(pk, &m, level).unwrap());
            result.capsule.clone()
        });
        let capsule = result;
        let found = needles.found(&stack);
        assert!(
            found.iter().all(|name| name.starts_with("m ")),
            "{}: {found:?}",
            at("Encaps")
        );
        needles.check(&at("Decaps"), || {
            drop(kem::decapsulate(&capsule, sk, level))
        });
        let package = [&capsule[..], &[0; 28], &[1; 100]].concat();
        needles.check(&at("decrypt"), || {
            hybrid::decrypt(&package, sk, level).unwrap_err()
        });
        let header = [&capsule[..], &[7; 12], &[0, 0, 1, 0]].concat();
        needles.check(&at("stream"), || {
            let stream = stream::StreamDecryptor::from_header(&header, sk, level);
            let mut stream = black_box(stream.unwrap());
            stream.decrypt_chunk(&[1; 50], &[2; 16]).unwrap_err();
            stream.process_eof(&[2; 16]).unwrap_err()
        });

        let (blob, stack) = stack_after(|| key_wrap::wrap_secret_key(sk, PASSWORD, level));
        let blob = blob.unwrap();
        let mut key = [0; 32];
        let params = Params::new(65_536, 3, 1, None).unwrap();
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                PASSWORD,
                &blob[12..28],
                &mut key,
                vec![Block::default(); 65_536],
            )
            .unwrap();
        needles.add_aes("key derived from the password", &key);
        assert_eq!(needles.found(&stack), [""; 0], "{}", at("key wrap"));
        needles.check(&at("unwrap"), || {
            drop(key_wrap::unwrap_secret_key(&blob, PASSWORD).unwrap())
        });
    }
}

#[test]
fn secrets_of_a_signing_key_do_not_stay_on_the_stack() {
    let recipient = SecretKey::generate(SecurityLevel::MlKem512).unwrap();
    let public = recipient.public_key();
    let parameters = [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87];
    for (&level, p) in SignatureLevel::all().iter().zip(parameters) {
        // Through a saved key, which is how the test knows the seed.
        let seed: [u8; 32] = std::array::from_fn(|i| 101 + i as u8);
        let blob = key_wrap::wrap_signing_seed(&seed, PASSWORD, level).unwrap();
        let text = pem::encode(pem::ENCRYPTED_SIGNING_KEY, &blob);
        let (_, secret) = mldsa::keygen(&seed, p);

        let mut needles = Needles::default();
        needles.add("seed", &seed);
        needles.add("K", &secret[32..64]);
        needles.add("password", PASSWORD);
        let short = 32 * p.eta_bits as usize;
        let (s, t0) = secret[128..].split_at(short * (p.k + p.l));
        needles.add("s1 and s2, encoded", s);
        needles.add("t0, encoded", t0);
        let polys = s.chunks_exact(short);
        let polys: Vec<_> = polys
            .map(|bytes| encode::unpack_from(bytes, p.eta_bits, p.eta))
            .collect();
        // Four coefficients that are not in the challenge, whose values are 0, 1 and -1, or in
        // clean memory.
        for four in polys.iter().flat_map(|poly| poly.0.chunks_exact(4)) {
            let small = |c: &u32| [0, 1, Q - 1].contains(c);
            if !four.contains(&0) && !four.iter().all(small) {
                let bytes: Vec<u8> = four.iter().flat_map(|c| c.to_ne_bytes()).collect();
                needles.add("s", &bytes);
            }
        }
        for poly in ntt_all(polys) {
            let bytes: Vec<u8> = poly.0.iter().flat_map(|c| c.to_ne_bytes()).collect();
            needles.add("NTT of s", &bytes);
        }

        let at = |name: &str| format!("{name}, {level:?}");
        let key = needles.check(&at("load"), || {
            Box::new(SigningKey::from_encrypted_pem(&text, PASSWORD).unwrap())
        });
        needles.check(&at("sign"), || key.sign(b"message", b"").unwrap());
        needles.check(&at("sign in pieces"), || {
            let mut signer = StreamSigner::new(&key, b"").unwrap();
            signer.update(b"message");
            signer.sign().unwrap()
        });
        let package = needles.check(&at("encrypt_signed"), || {
            public.encrypt_signed(b"message", &key).unwrap()
        });
        needles.check(&at("save"), || key.to_encrypted_pem(PASSWORD).unwrap());

        let mut needles = Needles::default();
        let capsule = &package[..SecurityLevel::MlKem512.capsule_size()];
        // The secret key only leaves the library encrypted.
        let text = recipient.to_encrypted_pem(PASSWORD).unwrap();
        let blob = pem::decode(pem::ENCRYPTED_SECRET_KEY, &text).unwrap();
        let (secret, kem_level) = key_wrap::unwrap_secret_key(&blob, PASSWORD).unwrap();
        let shared = kem::decapsulate(capsule, &secret, kem_level).unwrap();
        needles.add_aes("shared secret", &shared);
        needles.check(&at("decrypt_verified"), || {
            let opened = recipient.decrypt_verified(&package, key.verifying_key());
            opened.unwrap()
        });
    }
}

/// Clearing writes a return address below what it clears. Anything else there is left over
/// from an operation that needed more stack.
#[test]
fn every_operation_fits_in_the_stack_that_is_cleared() {
    for &level in SecurityLevel::all() {
        let keys = kem::generate_keypair(level).unwrap();
        let (pk, sk) = (&keys.public_key[..], &keys.secret_key[..]);
        let fits = |name: &str, stack: Vec<u8>| {
            let used = stack.len() - stack.iter().position(|byte| *byte != 0).unwrap();
            eprintln!("{level:?} {name}: {used} bytes");
            // The rest is for the functions above `on_clean_stack`.
            assert!(used < STACK_SIZE + 512, "{name}, {level:?}: {used} bytes");
        };
        fits(
            "KeyGen",
            stack_after(|| drop(kem::generate_keypair(level))).1,
        );
        let (package, stack) = stack_after(|| hybrid::encrypt(pk, b"hello", level).unwrap());
        fits("encrypt", stack);
        fits(
            "decrypt",
            stack_after(|| hybrid::decrypt(&package, sk, level).unwrap()).1,
        );
        fits(
            "stream",
            stack_after(|| {
                let (_, mut stream) =
                    stream::StreamEncryptor::for_recipient(pk, level, 64).unwrap();
                stream.encrypt_chunk(&[1; 64]).unwrap();
                stream.finalize().unwrap()
            })
            .1,
        );
        fits(
            "key wrap",
            stack_after(|| key_wrap::wrap_secret_key(sk, PASSWORD, level)).1,
        );
        for &signature_level in SignatureLevel::all() {
            let key = SigningKey::generate(signature_level).unwrap();
            let verifying = key.verifying_key();
            fits(
                "signing key",
                stack_after(|| drop(SigningKey::generate(signature_level))).1,
            );
            fits("sign", stack_after(|| key.sign(b"hello", b"")).1);
            let (package, stack) =
                stack_after(|| hybrid::encrypt_signed(pk, b"hello", level, &key).unwrap());
            fits("encrypt_signed", stack);
            fits(
                "decrypt_verified",
                stack_after(|| hybrid::decrypt_verified(&package, sk, level, verifying)).1,
            );
        }
    }
}
