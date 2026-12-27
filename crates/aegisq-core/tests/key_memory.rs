//! Memory that a key file can ask for, and what happens when there is none. The only test
//! in this file, because the allocator is shared by the whole process.

use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicUsize, Ordering};

use aegisq::hazmat::{key_wrap, pem};
use aegisq::{AegisQError, SecurityLevel};

const PASSWORD: &str = "contraseña de prueba";
const MIB: usize = 1024 * 1024;

/// Larger blocks are refused, like a system without memory does.
static LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);
static LARGEST: AtomicUsize = AtomicUsize::new(0);

struct Limited;

// SAFETY: forwards to `System`, or returns null, which means that the allocation failed.
unsafe impl GlobalAlloc for Limited {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), Ordering::Relaxed);
        if layout.size() > LIMIT.load(Ordering::Relaxed) {
            return null_mut();
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Limited = Limited;

/// Result of opening `blob`, and the largest block asked for.
fn open(blob: &[u8]) -> (Result<(), AegisQError>, usize) {
    LARGEST.store(0, Ordering::Relaxed);
    let result = key_wrap::unwrap_secret_key(blob, PASSWORD.as_bytes()).map(|_| ());
    (result, LARGEST.load(Ordering::Relaxed))
}

#[test]
fn a_key_file_cannot_ask_for_memory_without_limit() {
    let text = include_str!("data/keys/v2-512.key");
    let blob = pem::decode(pem::ENCRYPTED_SECRET_KEY, text).unwrap();
    assert_eq!(open(&blob), (Ok(()), 64 * MIB));

    LIMIT.store(MIB, Ordering::Relaxed);
    assert_eq!(open(&blob), (Err(AegisQError::OutOfMemory), 64 * MIB));
    let key = [0; 1632];
    let saved = key_wrap::wrap_secret_key(&key, b"password", SecurityLevel::MlKem512);
    assert_eq!(saved, Err(AegisQError::OutOfMemory));

    let with_cost = |kib: u32, passes: u8, lanes: u8| {
        let mut blob = blob.clone();
        blob[6..10].copy_from_slice(&kib.to_be_bytes());
        blob[10..12].copy_from_slice(&[passes, lanes]);
        blob
    };
    // At the limits, the only thing missing is the memory.
    for (kib, passes, lanes) in [
        (262_144, 4, 1),
        (262_144, 4, 4),
        (262_144, 1, 1),
        (4112, 255, 1),
    ] {
        let (result, asked) = open(&with_cost(kib, passes, lanes));
        assert_eq!(
            result,
            Err(AegisQError::OutOfMemory),
            "{kib} {passes} {lanes}"
        );
        assert_eq!(asked, kib as usize * 1024);
    }
    // Beyond them, nothing is reserved.
    for (kib, passes, lanes) in [
        (262_145, 1, 1),
        (262_144, 5, 1),
        (4113, 255, 1),
        (65_536, 3, 5),
        (65_536, 3, 0),
        (65_536, 0, 1),
        (7, 1, 1),
        (31, 1, 4),
        (0, 0, 0),
        (u32::MAX, 255, 255),
    ] {
        let (result, asked) = open(&with_cost(kib, passes, lanes));
        let rejected = matches!(result, Err(AegisQError::KeySerializationError(_)));
        assert!(rejected, "{kib} {passes} {lanes}: {result:?}");
        assert_eq!(asked, 0, "{kib} {passes} {lanes}");
    }
}
