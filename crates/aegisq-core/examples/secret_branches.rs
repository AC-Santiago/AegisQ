//! Marks secrets as undefined memory so that Valgrind memcheck reports every branch
//! or address that depends on them. Run by `.github/scripts/check-secret-branches.py`;
//! outside Valgrind the marks do nothing.

use std::hint::black_box;

use aegisq_core::SecurityLevel;
use aegisq_core::hazmat::{hybrid, kem, key_wrap};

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
    let level = SecurityLevel::all()[level.parse::<usize>().unwrap()];

    let keys = kem::generate_keypair_deterministic(&[7; 32], &[9; 32], level);
    let (pk, sk) = (keys.public_key, keys.secret_key);
    let message = [0x5a; 32];
    let encapsulated = kem::encapsulate_deterministic(&pk, &message, level).unwrap();
    let package = hybrid::encrypt(&pk, b"hello", level).unwrap();
    let blob = key_wrap::wrap_secret_key(&sk, &message, level).unwrap();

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
        "unwrap" => {
            secret(&message);
            let (key, _) = key_wrap::unwrap_secret_key(&blob, &message).unwrap();
            public(&key);
            assert!(key.as_slice() == sk.as_slice());
        }
        _ => panic!("unknown operation"),
    }
    println!("done");
}
