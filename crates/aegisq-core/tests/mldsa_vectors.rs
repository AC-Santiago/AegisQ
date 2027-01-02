//! The ML-DSA vectors of the NIST, FIPS 204. See `data/mldsa/make_vectors.py`.

use std::collections::BTreeMap;

use aegisq::hazmat::mldsa::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87, Params};
use aegisq::hazmat::mldsa::{self, hash_message, hash_message_with_context};
use sha3::{Digest, Sha3_256};

fn hex(text: &str) -> Vec<u8> {
    let byte = |pair: &[u8]| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap();
    let text = if text == "-" { "" } else { text };
    text.as_bytes().chunks(2).map(byte).collect()
}

fn digest(bytes: &[u8]) -> Vec<u8> {
    Sha3_256::digest(bytes).to_vec()
}

fn representative(interface: &str, key_hash: &[u8], message: &str, context: &str) -> [u8; 64] {
    let message = hex(message);
    match interface {
        "mu" => message.try_into().unwrap(),
        "internal" => *hash_message(key_hash, &[&message]),
        "external" => *hash_message_with_context(key_hash, &hex(context), &[&message]).unwrap(),
        _ => panic!("unknown interface {interface}"),
    }
}

fn check(checked_level: &str, p: &Params, rejections: usize) {
    let mut count = BTreeMap::new();
    let lines = include_str!("data/mldsa/acvp.txt").lines();
    let lines = lines.chain(include_str!("data/mldsa/rejections.txt").lines());
    for (number, line) in lines.enumerate() {
        let (operation, line) = line.split_once(' ').unwrap();
        let (level, line) = line.split_once(' ').unwrap();
        if level != checked_level {
            continue;
        }
        let fields: Vec<_> = line.split(' ').collect();
        let at = format!("line {}: {operation} {level}", number + 1);
        match (operation, &fields[..]) {
            ("keygen", [seed, public_hash, secret_hash]) => {
                let (public, secret) = mldsa::keygen(&hex(seed).try_into().unwrap(), p);
                assert_eq!(public.len(), p.public_key_size(), "{at}");
                assert_eq!(secret.len(), p.secret_key_size(), "{at}");
                assert_eq!(digest(&public), hex(public_hash), "{at}");
                assert_eq!(digest(&secret), hex(secret_hash), "{at}");
            }
            ("sign", [interface, message, context, secret, randomness, hash]) => {
                let secret = hex(secret);
                let key_hash = mldsa::public_key_hash_of(&secret);
                let mu = representative(interface, key_hash, message, context);
                let randomness = hex(randomness).try_into().unwrap();
                let signature = mldsa::sign(&secret, &mu, &randomness, p).unwrap();
                assert_eq!(signature.len(), p.signature_size(), "{at}");
                assert_eq!(digest(&signature), hex(hash), "{at} {interface}");
            }
            ("verify", [interface, message, context, public, signature, valid]) => {
                let public = hex(public);
                let key_hash = mldsa::hash_public_key(&public);
                let mu = representative(interface, &*key_hash, message, context);
                let accepted = mldsa::verify(&public, &mu, &hex(signature), p);
                assert_eq!(accepted, *valid == "1", "{at} {interface}");
            }
            ("rejection", [seed, key_hash, message, hash]) => {
                let (public, secret) = mldsa::keygen(&hex(seed).try_into().unwrap(), p);
                assert_eq!(
                    digest(&[&public[..], &secret].concat()),
                    hex(key_hash),
                    "{at}"
                );
                let mu = hash_message(mldsa::public_key_hash_of(&secret), &[&hex(message)]);
                let signature = mldsa::sign(&secret, &mu, &[0; 32], p).unwrap();
                assert_eq!(digest(&signature), hex(hash), "{at}");
                assert!(mldsa::verify(&public, &mu, &signature, p), "{at}");
            }
            _ => panic!("{at}: unknown line"),
        }
        *count.entry(operation).or_insert(0) += 1;
    }
    let expected = [("keygen", 25), ("sign", 90), ("verify", 45)];
    let expected = BTreeMap::from_iter(expected.into_iter().chain([("rejection", rejections)]));
    assert_eq!(count, expected);
}

#[test]
fn ml_dsa_44() {
    check("44", &ML_DSA_44, 7);
}

#[test]
fn ml_dsa_65() {
    check("65", &ML_DSA_65, 10);
}

#[test]
fn ml_dsa_87() {
    check("87", &ML_DSA_87, 10);
}
