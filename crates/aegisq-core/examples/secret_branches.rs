//! Marks secrets as undefined memory so that Valgrind memcheck reports every branch
//! or address that depends on them. Run by `.github/scripts/check-secret-branches.py`;
//! outside Valgrind the marks do nothing.

use std::hint::black_box;

use aegisq::SecurityLevel;
use aegisq::hazmat::mldsa::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
use aegisq::hazmat::{hybrid, kem, key_wrap, mldsa, pem};

const MAKE_UNDEFINED: usize = 0x4d43_0001;
const MAKE_DEFINED: usize = 0x4d43_0002;

/// Valgrind client request (`valgrind.h`, amd64).
#[cfg(target_arch = "x86_64")]
fn request(code: usize, bytes: &[u8]) {
    let args = [code, bytes.as_ptr() as usize, bytes.len(), 0, 0, 0];
    // SAFETY: outside Valgrind the rotations add up to 128 bits and leave rdi as it
    // was, and `xchg rbx, rbx` does nothing. Under Valgrind it only reads `args`.
    unsafe {
        std::arch::asm!(
            "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51", "xchg rbx, rbx",
            in("rax") args.as_ptr(), inout("rdx") 0usize => _, inout("rdi") 0usize => _,
        );
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn request(_: usize, _: &[u8]) {}

fn secret(bytes: &[u8]) {
    request(MAKE_UNDEFINED, black_box(bytes));
}

fn public(bytes: &[u8]) {
    request(MAKE_DEFINED, black_box(bytes));
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (Some(operation), Some(level)) = (args.next(), args.next()) else {
        eprintln!("usage: secret_branches OPERATION LEVEL_INDEX");
        return;
    };
    let index = level.parse::<usize>().unwrap();
    let level = SecurityLevel::all()[index];
    let p = [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87][index];

    let keys = kem::generate_keypair_deterministic(&[7; 32], &[9; 32], level);
    let (pk, sk) = (keys.public_key, keys.secret_key);
    let message = [0x5a; 32];
    let encapsulated = kem::encapsulate_deterministic(&pk, &message, level).unwrap();
    let package = hybrid::encrypt(&pk, b"hello", level).unwrap();

    // The secret parts of dk = dk_pke || ek || H(ek) || z.
    let mark_key = || {
        secret(&sk[..pk.len() - 32]);
        secret(&sk[sk.len() - 32..]);
    };
    match operation.as_str() {
        // Must be reported: proves that the detection works.
        "control" => {
            secret(&message);
            if black_box(&message)[0] > 3 {
                println!("branch taken");
            }
        }
        "encaps" => {
            secret(&message);
            let result = kem::encapsulate_deterministic(&pk, &message, level).unwrap();
            public(&result.capsule);
            assert!(result.capsule == encapsulated.capsule);
        }
        "decaps" | "reject" => {
            let mut capsule = encapsulated.capsule;
            if operation == "reject" {
                capsule[3] ^= 1;
            }
            mark_key();
            let shared = kem::decapsulate(&capsule, &sk, level).unwrap();
            public(&shared);
            let accepted = shared == encapsulated.shared_secret;
            assert_eq!(accepted, operation == "decaps");
        }
        "decrypt" => {
            mark_key();
            let plaintext = hybrid::decrypt(&package, &sk, level).unwrap();
            public(&plaintext);
            assert!(plaintext == b"hello");
        }
        // A v1 key: with v2, Argon2id chooses addresses from the password by design. What
        // comes after deriving the key is the same code.
        "unwrap" => {
            let text = match level {
                SecurityLevel::MlKem512 => include_str!("../tests/data/keys/v1-1.8.0-512.key"),
                SecurityLevel::MlKem768 => include_str!("../tests/data/keys/v1-1.8.0-768.key"),
                SecurityLevel::MlKem1024 => include_str!("../tests/data/keys/v1-1.8.0-1024.key"),
            };
            let blob = pem::decode(pem::ENCRYPTED_SECRET_KEY, text).unwrap();
            let password = "contraseña de prueba".to_owned().into_bytes();
            secret(&password);
            let (key, _) = key_wrap::unwrap_secret_key(&blob, &password).unwrap();
            public(&key);
            let d = std::array::from_fn(|i| i as u8);
            let z = std::array::from_fn(|i| 32 + i as u8);
            let expected = kem::generate_keypair_deterministic(&d, &z, level);
            assert!(key.as_slice() == expected.secret_key.as_slice());
        }
        "signing key" => {
            let seed = [7; 32];
            let expected = mldsa::keygen(&seed, p);
            secret(&seed);
            let (public_key, secret_key) = mldsa::keygen(&seed, p);
            public(&public_key);
            public(&secret_key);
            assert!((public_key, secret_key) == expected);
        }
        "sign" => {
            let (public_key, secret_key) = mldsa::keygen(&[7; 32], p);
            let (mu, randomness) = ([5; 64], [3; 32]);
            let expected = mldsa::sign(&secret_key, &mu, &randomness, p).unwrap();
            // sk = rho || K || tr || s1 || s2 || t0: rho and tr come from the public key.
            secret(&secret_key[32..64]);
            secret(&secret_key[128..]);
            secret(&randomness);
            let signature = mldsa::sign(&secret_key, &mu, &randomness, p).unwrap();
            public(&signature);
            assert!(signature == expected);
            assert!(mldsa::verify(&public_key, &mu, &signature, p));
        }
        _ => panic!("unknown operation"),
    }
    println!("done");
}
