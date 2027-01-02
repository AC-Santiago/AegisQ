//! Helpers for arithmetic with secrets.

/// Returns `mask`, without the compiler knowing that it has only two values.
///
/// Otherwise LLVM uses a `select` on WebAssembly, which an engine may run as a branch on a
/// secret. Other targets do not need it.
#[inline]
pub(crate) const fn opaque<T: Copy>(mask: T) -> T {
    if cfg!(target_family = "wasm") {
        core::hint::black_box(mask)
    } else {
        mask
    }
}
