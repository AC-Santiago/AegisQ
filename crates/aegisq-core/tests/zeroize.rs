//! Every heap block is searched for known secrets when it is freed.
//!
//! Only the heap: copies left on the stack or in registers are not covered. The only
//! test in this file, because the allocator is shared by the whole process.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use aegisq::hazmat::mldsa::{self, encode, params::ML_DSA_65, poly::ntt_all};
use aegisq::hazmat::{hybrid, kem, key_wrap, mlkem::math::poly::Poly, pem};
use aegisq::{SecurityLevel, SignatureLevel, SigningKey};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use sha3::{Digest, Sha3_256, Sha3_512};
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update, XofReader};

type Needle = (&'static str, [u8; 16]);

static NEEDLES: OnceLock<Vec<Needle>> = OnceLock::new();
/// One bit for each needle found in a freed block.
static FOUND: AtomicUsize = AtomicUsize::new(0);
/// Only the memory of Argon2 is this large. All of it must be zero when it is freed.
const LARGE: usize = 1024 * 1024;
static LARGE_DIRTY: AtomicBool = AtomicBool::new(false);
static LARGE_FREED: AtomicUsize = AtomicUsize::new(0);

struct SearchOnFree;

// SAFETY: forwards to `System`, and reads each block only while it is still allocated.
// The default `realloc` calls `dealloc`, so blocks that move are searched too.
unsafe impl GlobalAlloc for SearchOnFree {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that the search never reads uninitialized memory.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if let Some(needles) = NEEDLES.get() {
            let bytes = unsafe { std::slice::from_raw_parts(block, layout.size()) };
            if bytes.len() >= LARGE {
                LARGE_FREED.fetch_add(1, Ordering::Relaxed);
                // SAFETY: any bytes are a valid u128.
                let (_, words, _) = unsafe { bytes.align_to::<u128>() };
                if words.iter().any(|word| *word != 0) {
                    LARGE_DIRTY.store(true, Ordering::Relaxed);
                }
                return unsafe { System.dealloc(block, layout) };
            }
            for window in bytes.windows(16) {
                for (bit, (_, needle)) in needles.iter().enumerate() {
                    if window == needle {
                        FOUND.fetch_or(1 << bit, Ordering::Relaxed);
                    }
                }
            }
        }
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: SearchOnFree = SearchOnFree;

fn found() -> Vec<&'static str> {
    let bits = FOUND.swap(0, Ordering::Relaxed);
    let needles = NEEDLES.get().unwrap().iter().enumerate();
    needles
        .filter(|(bit, _)| bits >> bit & 1 == 1)
        .map(|(_, (name, _))| *name)
        .collect()
}

fn first_16(bytes: &[u8]) -> [u8; 16] {
    bytes[..16].try_into().unwrap()
}

fn coefficients(values: impl Iterator<Item = u16>) -> [u8; 16] {
    let bytes: Vec<u8> = values.take(8).flat_map(u16::to_ne_bytes).collect();
    first_16(&bytes)
}

fn prf(seed: &[u8], nonce: u8) -> [u8; 128] {
    let mut hasher = Shake256::default();
    hasher.update(seed);
    hasher.update(&[nonce]);
    let mut out = [0; 128];
    hasher.finalize_xof().read(&mut out);
    out
}

/// SamplePolyCBD with eta = 2.
fn noise(bytes: &[u8]) -> impl Iterator<Item = u16> {
    let nibbles = bytes.iter().flat_map(|b| [b & 15, b >> 4]);
    nibbles.map(|n| {
        let (x, y) = ((n & 3).count_ones(), (n >> 2).count_ones());
        ((3329 + x - y) % 3329) as u16
    })
}

#[test]
fn secrets_are_cleared_before_their_memory_is_freed() {
    let level = SecurityLevel::MlKem768;
    let k = 3;
    let d: [u8; 32] = std::array::from_fn(|i| 101 + i as u8);
    let z: [u8; 32] = std::array::from_fn(|i| 161 + i as u8);
    let m: [u8; 32] = std::array::from_fn(|i| 211 + i as u8);
    let password = "contraseña de prueba".as_bytes();
    let saved = include_str!("data/keys/v2-768.key");
    let saved = pem::decode(pem::ENCRYPTED_SECRET_KEY, saved).unwrap();

    let keys = kem::generate_keypair_deterministic(&d, &z, level);
    let (pk, sk) = (&keys.public_key, &keys.secret_key);
    let capsule = {
        let result = kem::encapsulate_deterministic(pk, &m, level).unwrap();
        let sigma = Sha3_512::digest([&d[..], &[k]].concat());
        let k_and_r = Sha3_512::digest([&m[..], &Sha3_256::digest(pk)].concat());
        let r = &k_and_r[32..];
        let s_hat = Poly::from_bytes(sk[..384].try_into().unwrap());
        let mut altered = result.capsule.clone();
        altered[0] ^= 1;
        let rejected = kem::decapsulate(&altered, sk, level).unwrap();
        let mut wrap_key = [0; 32];
        let mut memory = vec![Block::default(); 65_536];
        let params = Params::new(65_536, 3, 1, None).unwrap();
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(password, &saved[12..28], &mut wrap_key, &mut memory)
            .unwrap();
        let seed: [u8; 32] = std::array::from_fn(|i| 11 + i as u8);
        let (_, signing) = mldsa::keygen(&seed, &ML_DSA_65);
        let short = 32 * ML_DSA_65.eta_bits as usize;
        let s1 = encode::unpack_from(&signing[128..][..short], ML_DSA_65.eta_bits, 4);
        let four = |values: &[u32]| {
            let bytes: Vec<u8> = values.iter().flat_map(|c| c.to_ne_bytes()).collect();
            first_16(&bytes)
        };
        let needles: Vec<Needle> = vec![
            ("control", *b"not a real value"),
            ("seed of the signing key", first_16(&seed)),
            ("K of the signing key", first_16(&signing[32..])),
            ("s1, encoded", first_16(&signing[128..])),
            ("s1, polynomial", four(&s1.0)),
            ("s1, NTT", four(&ntt_all(vec![s1])[0].0)),
            ("d", first_16(&d)),
            ("z", first_16(&z)),
            ("m", first_16(&m)),
            ("sigma", first_16(&sigma[32..])),
            ("PRF output in KeyGen", first_16(&prf(&sigma[32..], 0))),
            ("s, encoded", first_16(sk)),
            (
                "s, polynomial",
                coefficients(s_hat.coeffs().iter().map(|c| c.value())),
            ),
            ("shared secret", first_16(&k_and_r)),
            ("r", first_16(r)),
            ("PRF output in Encrypt", first_16(&prf(r, 0))),
            ("e1", coefficients(noise(&prf(r, k)))),
            ("rejection secret", first_16(&rejected)),
            ("password", first_16(password)),
            ("key derived from the password", first_16(&wrap_key)),
        ];
        assert!(NEEDLES.set(needles).is_ok());
        result.capsule
    };

    drop(NEEDLES.get().unwrap()[0].1.to_vec());
    assert_eq!(found(), ["control"], "the search must detect a dirty block");
    drop(std::hint::black_box(vec![1u8; LARGE]));
    assert!(LARGE_DIRTY.swap(false, Ordering::Relaxed));
    LARGE_FREED.store(0, Ordering::Relaxed);

    drop(kem::generate_keypair_deterministic(&d, &z, level));
    assert_eq!(found(), [""; 0], "KeyGen");

    drop(kem::encapsulate_deterministic(pk, &m, level).unwrap());
    assert_eq!(found(), [""; 0], "Encaps");

    drop(kem::decapsulate(&capsule, sk, level).unwrap());
    assert_eq!(found(), [""; 0], "Decaps");

    let mut altered = capsule.clone();
    altered[0] ^= 1;
    drop(kem::decapsulate(&altered, sk, level).unwrap());
    assert_eq!(found(), [""; 0], "implicit rejection");

    let package = [&capsule[..], &[0; 28]].concat();
    assert!(hybrid::decrypt(&package, sk, level).is_err());
    assert_eq!(found(), [""; 0], "decrypt with a wrong tag");

    let blob = key_wrap::wrap_secret_key(sk, password, level).unwrap();
    drop(key_wrap::unwrap_secret_key(&blob, password).unwrap());
    assert_eq!(found(), [""; 0], "key wrap");

    drop(key_wrap::unwrap_secret_key(&saved, password).unwrap());
    assert_eq!(found(), [""; 0], "unwrap of a saved key");

    let mut altered = saved.clone();
    altered[100] ^= 1;
    assert!(key_wrap::unwrap_secret_key(&altered, password).is_err());
    assert_eq!(found(), [""; 0], "unwrap of an altered key");

    let mut damaged = sk.to_vec();
    let hash_start = damaged.len() - 64;
    damaged[hash_start] ^= 1;
    let blob = key_wrap::wrap_secret_key(&damaged, password, level).unwrap();
    damaged.fill(0);
    drop(std::hint::black_box(damaged));
    assert!(key_wrap::unwrap_secret_key(&blob, password).is_err());
    assert_eq!(found(), [""; 0], "unwrap of a damaged key");

    let seed: [u8; 32] = std::array::from_fn(|i| 11 + i as u8);
    let blob = key_wrap::wrap_signing_seed(&seed, password, SignatureLevel::MlDsa65).unwrap();
    let text = pem::encode(pem::ENCRYPTED_SIGNING_KEY, &blob);
    let key = SigningKey::from_encrypted_pem(&text, password).unwrap();
    assert_eq!(found(), [""; 0], "load a signing key");
    let signature = key.sign(b"message", b"").unwrap();
    assert_eq!(found(), [""; 0], "sign");
    key.verifying_key()
        .verify(b"message", &signature, b"")
        .unwrap();

    // The plaintext is a known secret here: no copy of it may stay.
    let package = hybrid::encrypt_signed(pk, password, level, &key).unwrap();
    assert_eq!(found(), [""; 0], "encrypt_signed");
    let mut opened = hybrid::decrypt_verified(&package, sk, level, key.verifying_key()).unwrap();
    assert!(opened == password);
    opened.fill(0);
    let stranger = SigningKey::generate(SignatureLevel::MlDsa65).unwrap();
    let result = hybrid::decrypt_verified(&package, sk, level, stranger.verifying_key());
    assert!(result.is_err());
    assert_eq!(found(), [""; 0], "decrypt_verified");
    drop(key);
    assert_eq!(found(), [""; 0], "SigningKey");

    assert_eq!(LARGE_FREED.load(Ordering::Relaxed), 8);
    assert!(!LARGE_DIRTY.load(Ordering::Relaxed), "memory of Argon2");

    drop(keys);
    assert_eq!(found(), [""; 0], "KeyPair");
}
