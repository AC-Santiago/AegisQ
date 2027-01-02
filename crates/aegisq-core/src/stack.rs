//! Clears the stack after an operation with secrets.
//!
//! `Zeroizing` clears a value where it is dropped. The copies that the compiler leaves when it
//! moves a value, or that the AES code makes of its round keys, stay on the stack.

/// More than any operation uses in release: 13 KiB on x86-64. `tests/stack.rs` checks it.
pub(crate) const STACK_SIZE: usize = 16 * 1024;

/// Runs `operation` and clears the stack that it used. Its result must not hold secrets by
/// value, only on the heap: it is moved to the stack of the caller. Do not nest it: each
/// level needs its own `STACK_SIZE`.
pub(crate) fn on_clean_stack<T>(operation: impl FnOnce() -> T) -> T {
    // Not inlined: its stack has to be below this function for `zeroize_stack` to cover it.
    #[inline(never)]
    fn run<T>(operation: impl FnOnce() -> T) -> T {
        operation()
    }
    let result = run(operation);
    zeroize::zeroize_stack::<STACK_SIZE>();
    result
}
